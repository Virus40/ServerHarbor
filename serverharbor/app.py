"""GTK4 desktop interface. All network operations run off the UI thread."""
import argparse
import concurrent.futures
import datetime
import json
import tempfile
import time
from .credentials import Keyring, resolve_password, first_sign_in
from .appearance import GROUPS, PAGE_GROUP
from .setup import (PROBE_COMMAND,parse_probe,docker_install_plan,portainer_plan,container_plan,volume_plan,setup_command,execute_plan)
import traceback
import os
import sys

import gi
gi.require_version("Gtk","4.0")
gi.require_version("Adw","1")
from gi.repository import Adw, Gio, GLib, Gtk, Gdk, Pango
from .appearance_ui import AppearanceMixin
from . import APP_ID, __version__
from .core import (Server, Store, HarborError, AuthenticationError, scan_key, run_remote, parse_metrics,
                   parse_services, parse_docker, service_command, docker_command,
                   METRIC_COMMAND, inventory_command, inventory_failure, elevated_action, sudo_needs_password, Snapshot, Disk)

CSS = """
window { background: @window_bg_color; }
.sidebar { background: alpha(@window_fg_color, .035); padding: 18px 12px; }
.page { padding: 24px; }
.card { background: @card_bg_color; border: 1px solid alpha(@window_fg_color,.10);
        border-radius: 14px; padding: 16px; }
.metric { font-size: 29px; font-weight: 750; }
.heading { font-size: 25px; font-weight: 750; }
.section { font-size: 16px; font-weight: 700; }
.muted { color: alpha(@window_fg_color,.67); }
.good { color: @success_color; }
.warning { color: @warning_color; }
.status-pill { padding: 5px 10px; border-radius: 999px; background: alpha(@window_fg_color,.07); }
.server-list row { border-radius: 10px; margin: 2px 0px; padding: 7px; }
.record { padding: 10px 2px; }
.nav { padding: 6px; }
progressbar trough { min-height: 8px; border-radius: 8px; }
progressbar progress { min-height: 8px; border-radius: 8px; }
.console { font-family: monospace; padding: 10px; }
"""

from .widgets import box, label, button, clear, scroll, release_focus

def gib(k): return f"{k/1024**2:.1f} GiB"

def uptime(seconds):
    mins=int(seconds//60); days,mins=divmod(mins,1440); hours,mins=divmod(mins,60)
    return (f"{days}d " if days else "")+f"{hours}h {mins}m"

from .management_ui import ManagementMixin
from .billing_ui import BillingMixin
from .dashboard_ui import DashboardMixin
from .harborguard_ui import HarborGuardMixin
from .time_machine_ui import TimeMachineMixin
from .recovery_ui import RecoveryMixin
from .migration_ui import MigrationMixin
from .assistant_ui import AssistantMixin
from .dashboard import profile_allowed
from .dashboard_model import dashboard_for
from .polar_billing import load_config
from .management import FREE_LIMIT, RemoteCommandError

class Window(Adw.ApplicationWindow, ManagementMixin, BillingMixin, DashboardMixin, HarborGuardMixin, TimeMachineMixin, AppearanceMixin, RecoveryMixin, MigrationMixin, AssistantMixin):
    def __init__(self, app, pro=False, store=None, smoke=False):
        super().__init__(application=app,title="ServerHarbor"+(" • Pro Preview" if pro else ""))
        self.set_default_size(1120,760)
        self.set_size_request(880,560)
        self.store=store if store is not None else Store()
        self.smoke=smoke
        self.init_appearance()
        self.servers=[]
        self.selected=None
        self.rebuilding=False
        self.connected=False
        self.loaded_pages=set()
        self.admin_inventory=set()
        self.passwords={}
        self.sudo_passwords={}
        self.credential_status={}
        self.keyring=Keyring() if not smoke else None
        self.setup_probe=None
        self.auth_prompt=False
        self.busy=False
        self.auto=False
        self.snapshot=None
        self.overview_error=None
        self.init_billing(pro)
        self.term_session=None
        self.pool=concurrent.futures.ThreadPoolExecutor(max_workers=1)
        self.closed=False
        self.load_error=None
        try: self.servers=self.store.load()
        except HarborError as e: self.load_error=str(e)
        self.connect("close-request",self.on_close)
        root=box(spacing=0)
        head=Adw.HeaderBar()
        self.title_widget=Adw.WindowTitle(title="ServerHarbor",subtitle="Pro preview" if self._preview else "Server management • "+("Pro" if self.pro else "Free"))
        head.set_title_widget(self.title_widget)
        self.upgrade_btn=button("Pro" if self.pro else "Upgrade",self.open_billing)
        head.pack_end(self.upgrade_btn)
        settings=Gtk.MenuButton(label="Settings")
        settings_popover=Gtk.Popover(); settings.set_popover(settings_popover)
        settings_box=box(spacing=4); settings_popover.set_child(settings_box)
        for title,action in (("Appearance",self.open_appearance),("Check password storage",self.check_keyring),("About ServerHarbor",self.about)):
            settings_box.append(button(title,lambda fn=action:(settings_popover.popdown(),fn())))
        head.pack_end(settings)
        root.append(head)
        layout=box(False,0); layout.set_vexpand(True)
        root.append(layout); self.set_content(root)
        side=box(spacing=10,css="sidebar"); side.set_hexpand(False); self.sidebar=side; layout.append(side)
        self.apply_appearance()
        side.append(label("SERVERS","caption"))
        self.plan_label=label("","muted",True); side.append(self.plan_label)
        self.servers_list=Gtk.ListBox(selection_mode=Gtk.SelectionMode.SINGLE,activate_on_single_click=False)
        self.servers_list.add_css_class("server-list"); self.servers_list.add_css_class("navigation-sidebar")
        self.servers_list.connect("row-selected",self.select_server)
        self.servers_list.connect("row-activated",self.activate_server)
        side.append(scroll(self.servers_list))
        self.add_btn=button("+  Add server",self.add_server,"suggested-action"); side.append(self.add_btn)
        self.server_options=Gtk.MenuButton(label="Server options")
        options=Gtk.Popover(); self.server_options.set_popover(options)
        menu=box(spacing=4); options.set_child(menu)
        def option(title,fn,css=None):
            btn=button(title,lambda:(options.popdown(),fn()),css); menu.append(btn); return btn
        self.edit_btn=option("Edit server",self.edit_server)
        self.trust_btn=option("Verify host key",self.verify_key)
        self.password_btn=option("Sign in with password",self.password_login)
        self.forget_btn=option("Forget saved password",self.forget_password)
        self.disconnect_btn=option("Disconnect",self.disconnect)
        menu.append(Gtk.Separator())
        self.remove_btn=option("Remove server",self.remove_server,"destructive-action")
        side.append(self.server_options)
        side.append(Gtk.Separator())
        self.credential_label=label("SSH key or password","muted",True)
        side.append(self.credential_label)
        layout.append(Gtk.Separator(orientation=Gtk.Orientation.VERTICAL))
        main=box(spacing=0); main.set_hexpand(True); main.set_vexpand(True); layout.append(main)
        top=box(False,12,css="page")
        meta=box(spacing=3); meta.set_hexpand(True)
        self.server_title=label("Your servers","heading",True); self.server_title.set_wrap_mode(Pango.WrapMode.WORD_CHAR); self.server_sub=label("Add a Linux server to begin.","muted",True); self.server_sub.set_wrap_mode(Pango.WrapMode.WORD_CHAR); meta.append(self.server_title); meta.append(self.server_sub); top.append(meta)
        self.status=label("Not connected","status-pill"); self.status.set_valign(Gtk.Align.CENTER); top.append(self.status)
        self.refresh_btn=button("Connect",self.refresh,"suggested-action"); self.refresh_btn.set_valign(Gtk.Align.CENTER); top.append(self.refresh_btn); main.append(top)
        self.stack=Gtk.Stack(transition_type=Gtk.StackTransitionType.NONE,
                             hhomogeneous=False,vhomogeneous=False)
        self.stack.set_vexpand(True); self.stack.set_hexpand(True)
        self.stack.set_size_request(-1,180)
        nav=box(spacing=4,css="nav"); main.append(nav)
        self.overview=box(spacing=14,css="page"); self.stack.add_titled(scroll(self.overview),"overview","Overview")
        self.assistant_page=box(spacing=12,css="page"); self.stack.add_titled(scroll(self.assistant_page),"assistant","Assistant")
        self.recovery_page=box(spacing=12,css="page"); self.stack.add_titled(scroll(self.recovery_page),"recovery","Intelligent Recovery")
        self.guard_page=box(spacing=12,css="page"); self.stack.add_titled(scroll(self.guard_page),"guard","HarborGuard")
        self.time_machine_page=box(spacing=12,css="page"); self.stack.add_titled(scroll(self.time_machine_page),"time_machine","Time Machine")
        self.services=box(spacing=12,css="page"); self.stack.add_titled(scroll(self.services),"services","Services")
        self.containers=box(spacing=12,css="page"); self.stack.add_titled(scroll(self.containers),"containers","Containers")
        self.command=box(spacing=12,css="page"); self.stack.add_titled(scroll(self.command),"command","Commands")
        self.setup_page=box(spacing=12,css="page"); self.stack.add_titled(scroll(self.setup_page),"setup","Setup")
        self.history=box(spacing=12,css="page"); self.stack.add_titled(scroll(self.history),"history","History" if self.pro else "Pro")
        self.terminal_page=box(spacing=12,css="page"); self.stack.add_titled(self.terminal_page,"terminal","Terminal")
        self.files_page=box(spacing=12,css="page"); self.stack.add_titled(scroll(self.files_page),"files","Files")
        self.compose_page=box(spacing=12,css="page"); self.stack.add_titled(scroll(self.compose_page),"compose","Compose")
        self.migration_page=box(spacing=12,css="page"); self.stack.add_titled(scroll(self.migration_page),"migration","Migration")
        self.updates_page=box(spacing=12,css="page"); self.stack.add_titled(scroll(self.updates_page),"updates","Updates")
        self.nav_buttons={}; self.group_buttons={}; self.group_rows={}; self.last_group_page={}
        self.nav_sync=False
        primary=box(False,5,css="sh-nav-primary"); nav.append(primary)
        secondary=box(spacing=0,css="sh-nav-secondary"); nav.append(secondary)
        first_group=None; first_page=None
        for group,pages in GROUPS.items():
            g=Gtk.ToggleButton(label=group); g.set_hexpand(True)
            if first_group is None: first_group=g
            else: g.set_group(first_group)
            g.connect("toggled",lambda btn,n=group:self.group_selected(btn,n))
            self.group_buttons[group]=g; primary.append(g)
            row=box(False,5); secondary.append(row); self.group_rows[group]=row
            self.last_group_page[group]="guard" if group=="Recovery" and not self.pro else pages[0]
            for name in pages:
                title=self.stack.get_page(self.stack.get_child_by_name(name)).get_title()
                if name=="overview": title="Overview"
                b=Gtk.ToggleButton(label=title); b.set_hexpand(True)
                if first_page is None: first_page=b
                else: b.set_group(first_page)
                b.connect("toggled",lambda btn,n=name:self.stack.set_visible_child_name(n) if btn.get_active() and not self.nav_sync else None)
                self.nav_buttons[name]=b; row.append(b)
        self.sync_navigation("overview")
        self.stack.connect("notify::visible-child-name",self.page_changed)
        main.append(self.stack)  # mount the actual tab content, not only the switcher
        self.bottom=label("Ready","muted",True,selectable=True); self.bottom.set_margin_start(24); self.bottom.set_margin_end(24); self.bottom.set_margin_bottom(10)
        main.append(self.bottom)
        self.build_command()
        self.rebuild_servers(self.store.last_selected() or (self.servers[0].id if self.servers else None))
        GLib.timeout_add_seconds(30,self.tick)
        if not self.smoke:
            GLib.timeout_add_seconds(5,self.edition_tick)
            GLib.idle_add(lambda:(self.edition_tick(),False)[1])
        if self.load_error: GLib.idle_add(lambda: self.alert("Profile storage problem",self.load_error))

    def group_selected(self,btn,group):
        if btn.get_active() and not self.nav_sync:
            self.stack.set_visible_child_name(self.last_group_page[group])

    def sync_navigation(self,page):
        if page not in PAGE_GROUP: return
        group=PAGE_GROUP[page]
        self.nav_sync=True
        try:
            self.last_group_page[group]=page
            for name,row in self.group_rows.items():
                if name!=group and row.get_visible(): release_focus(row)
                row.set_visible(name==group)
            self.group_buttons[group].set_active(True)
            self.nav_buttons[page].set_active(True)
        finally: self.nav_sync=False

    def page_changed(self,*_):
        page=self.stack.get_visible_child_name()
        self.sync_navigation(page)
        self.update_controls()
        if page=="history" and hasattr(self,"history"):
            self.render_history()
        else:
            if page=="assistant": self.render_assistant()
            if page=="recovery": self.render_recovery()
            if page=="migration": self.render_migration()
            if page=="guard": self.render_guard()
            if page=="time_machine": self.render_time_machine()
            GLib.idle_add(self.load_visible_inventory)

    def load_visible_inventory(self):
        if self.closed or self.smoke or self.busy or self.auth_prompt or not self.connected or not self.profile_allowed(self.selected): return False
        page=self.stack.get_visible_child_name()
        if page in ("services","containers") and page not in self.loaded_pages:
            self.load_inventory(page)
        elif page=="setup" and "setup" not in self.loaded_pages:
            self.check_setup()
        elif page=="guard" and "guard" not in self.loaded_pages:
            self.scan_guard()
        elif page=="files" and "files" not in self.loaded_pages:
            self.browse_files(self.file_path)
        return False

    def on_close(self,*_):
        self.closed=True; self.close_appearance(); self.close_time_machine_dialog(); self.close_dashboard_editor(); self.release_dashboard_css("sh-dashboard-live"); self.billing_pool.shutdown(wait=False,cancel_futures=True); self.stop_terminal(); self.passwords.clear(); self.sudo_passwords.clear(); self.pool.shutdown(wait=False,cancel_futures=True); return False

    def alert(self,title,body):
        d=Adw.MessageDialog(transient_for=self,modal=True,heading=title,body=str(body))
        d.add_response("ok","OK"); d.present()
        return False

    def confirm(self,title,body,fn,action="Continue",danger=False):
        d=Adw.MessageDialog(transient_for=self,modal=True,heading=title,body=body)
        d.add_response("cancel","Cancel"); d.add_response("yes",action)
        d.set_default_response("cancel"); d.set_close_response("cancel")
        if danger: d.set_response_appearance("yes",Adw.ResponseAppearance.DESTRUCTIVE)
        else: d.set_response_appearance("yes",Adw.ResponseAppearance.SUGGESTED)
        d.connect("response",lambda _d,response: fn() if response=="yes" else None); d.present()

    def check_keyring(self):
        if self.closed or self.smoke: return
        f=self.pool.submit(self.keyring.probe)
        def finish():
            if not self.closed:
                try: _status,body=f.result()
                except Exception: body="Desktop keyring check failed."
                self.alert("Password storage",body+"\n\nRemembered SSH passwords are stored only in your desktop keyring. Administrator passwords are never saved.")
            return False
        f.add_done_callback(lambda _:GLib.idle_add(finish))

    def about(self):
        self.alert("ServerHarbor "+__version__, "Free • Local-first • SSH based\n\n" +
                   ("Pro preview is enabled for development; no charges." if self._preview else
                    "Free: two servers, monitoring, services, containers, guided setup, terminal, files and package checks. Pro: unlimited profiles, customized dashboard, Compose, maintenance, history and HarborGuard change tracking and Time Machine recovery points, Intelligent Recovery, Server Migration and Server Assistant. No ads or telemetry. Select Upgrade or Pro for billing."))

    def rebuild_servers(self, select_id=None):
        # GTK may emit selection changes while removing rows. Block those
        # callbacks and render once from the final, authoritative selection.
        self.rebuilding=True
        chosen=None
        try:
            release_focus(self.servers_list)
            while (row:=self.servers_list.get_row_at_index(0)) is not None:
                self.servers_list.remove(row)
            for p in self.servers:
                r=Gtk.ListBoxRow(); r.profile=p
                content=box(spacing=3)
                name=label(p.name,"section"); name.set_ellipsize(Pango.EllipsizeMode.END); content.append(name)
                destination=label(p.destination,"muted"); destination.set_ellipsize(Pango.EllipsizeMode.END); content.append(destination)
                r.lock_badge=label("Pro required","warning"); r.lock_badge.set_visible(not self.profile_allowed(p)); content.append(r.lock_badge)
                r.set_child(content)
                r.set_tooltip_text(f"{p.name}\n{p.destination}\nDouble-click to edit")
                self.servers_list.append(r)
                if p.id==select_id: chosen=r
            if chosen is None and self.servers: chosen=self.servers_list.get_row_at_index(0)
            self.servers_list.select_row(chosen)
        finally:
            self.rebuilding=False
        self.select_server(self.servers_list,chosen)

    def profile_allowed(self,p): return profile_allowed(self.pro,self.servers,p)

    def activate_server(self,_list,row):
        if not row or self.busy or self.auth_prompt: return
        self.servers_list.select_row(row)
        self.edit_server()

    def add_server(self):
        if not self.pro and len(self.servers)>=FREE_LIMIT: return self.alert("Free server limit","Free supports two profiles. Remove one or unlock Pro.")
        self.profile_dialog()
    def edit_server(self):
        if self.selected and not self.busy and not self.auth_prompt:
            self.profile_dialog(self.selected)

    def profile_dialog(self,previous=None):
        if self.load_error: return self.alert("Storage unavailable",self.load_error)
        if self.busy or self.auth_prompt: return
        d=Adw.MessageDialog(transient_for=self,modal=True,heading="Edit server" if previous else "Add server",
            body="Paste the SSH command you normally use, or enter username@server. Port 22 is automatic.")
        inputs=box(spacing=10)
        inputs.append(label("SSH connection"))
        dest=Gtk.Entry(placeholder_text="ssh username@192.168.1.100")
        if previous: dest.set_text(f"{previous.user}@{previous.host}")
        inputs.append(dest)
        inputs.append(label("Display name (optional)"))
        name=Gtk.Entry(placeholder_text="Home server")
        if previous: name.set_text(previous.name)
        inputs.append(name)
        advance=Gtk.Expander(label="Advanced connection settings")
        portbox=box(spacing=4)
        portbox.append(label("Custom SSH port (optional)"))
        port=Gtk.Entry(placeholder_text="22 (default)",input_purpose=Gtk.InputPurpose.DIGITS)
        if previous and previous.port!=22:
            port.set_text(str(previous.port)); advance.set_expanded(True)
        portbox.append(port); advance.set_child(portbox); inputs.append(advance)
        auto_check=Gtk.CheckButton(label="Automatically connect when selected",active=previous.auto_connect if previous else True)
        inputs.append(auto_check)
        if previous:
            inputs.append(label("Changing the address or port requires host key verification again and starts a new history.","muted",True))
        message=label("","warning",True); inputs.append(message)
        d.set_extra_child(inputs); d.add_response("cancel","Cancel"); d.add_response("save","Save" if previous else "Add & connect")
        d.set_close_response("cancel"); d.set_default_response("save")
        d.set_response_appearance("save",Adw.ResponseAppearance.SUGGESTED)
        def profile():
            return Server.from_connection(name.get_text(),dest.get_text(),port.get_text(),previous,auto_connect=auto_check.get_active())
        def validate(*_):
            try:
                profile(); message.set_text(""); d.set_response_enabled("save",True)
            except HarborError as e:
                message.set_text(str(e) if dest.get_text().strip() else "")
                d.set_response_enabled("save",False)
        for e in (name,dest,port): e.connect("changed",validate)
        validate()
        def response(_d,r):
            if r!="save": return
            try:
                p=profile()
                self.servers=self.store.upsert(p,previous,limit=None if self.pro else FREE_LIMIT)
                if previous:
                    self.passwords.pop(previous.id,None); self.sudo_passwords.pop(previous.id,None)
                    self.credential_status.pop(previous.id,None)
                    if previous.destination!=p.destination:
                        self.clear_saved_for(previous)
                self.rebuild_servers(p.id)
                if previous and p.id!=previous.id:
                    try: self.store.purge(previous)
                    except OSError: self.bottom.set_text("Profile updated; old local history/key cleanup failed.")
                if previous is None:
                    GLib.idle_add(self.connect_after_add,p.id)
            except (HarborError,OSError) as e: self.alert("Could not save server",e)
        d.connect("response",response); d.present()

    def connect_after_add(self,profile_id):
        if self.selected and self.selected.id==profile_id and not self.closed:
            self.stack.set_visible_child_name("overview"); self.refresh()
        return False

    def remove_server(self):
        p=self.selected
        if not p or self.busy or self.auth_prompt: return
        def do():
            try:
                persisted=self.store.delete(p)
            except (HarborError,OSError) as e:
                self.alert("Could not remove profile",e); return
            self.passwords.pop(p.id,None); self.sudo_passwords.pop(p.id,None)
            self.credential_status.pop(p.id,None)
            self.clear_saved_for(p)
            self.servers=persisted
            self.rebuild_servers()
            self.bottom.set_text(f"Removed {p.name}.")
            try: self.store.purge(p)
            except OSError: self.bottom.set_text(f"Removed {p.name}; old local key/history cleanup failed.")
        self.confirm("Remove "+p.name+"?", "This removes the local profile, pinned host key, per-server dashboard, saved monitoring/HarborGuard history, Intelligent Recovery journal, Time Machine recovery points and local migration history. Migration staging on other servers is not deleted. The remote server is not changed.",do,"Remove",True)

    def select_server(self,_list,row,allow_auto=True):
        if self.rebuilding: return
        self.selected=row.profile if row is not None else None
        self.connected=False
        self.loaded_pages.clear()
        self.admin_inventory.clear()
        self.setup_probe=None
        self.auto=False
        self.snapshot=None
        self.guard_report={}
        self.guard_note=""
        self.stack.set_visible_child_name("overview")
        self.reset_management()
        self.reset_guard()
        self.reset_time_machine()
        self.reset_recovery()
        self.reset_migration()
        self.reset_assistant()
        self.render_empty()
        if self.selected:
            self.server_title.set_text(self.selected.name)
            self.server_sub.set_text(self.selected.destination)
            self.status.set_text(("Ready" if self.store.trusted(self.selected) else "Unverified host") if self.profile_allowed(self.selected) else "Pro required")
            self.bottom.set_text("Select Connect to begin." if self.profile_allowed(self.selected) else "Profile saved; unlock Pro to manage more than two servers.")
        else: self.bottom.set_text("Ready")
        if not self.smoke:
            try: self.store.set_last_selected(self.selected)
            except OSError: pass
        self.update_controls()
        if allow_auto and not self.smoke and self.selected and self.profile_allowed(self.selected) and self.selected.auto_connect and self.store.trusted(self.selected):
            GLib.idle_add(self.auto_connect_profile,self.selected.id)

    def auto_connect_profile(self,profile_id):
        if not self.closed and not self.smoke and not self.busy and not self.auth_prompt and not self.connected and self.selected and self.selected.id==profile_id and self.profile_allowed(self.selected) and self.selected.auto_connect and self.store.trusted(self.selected):
            self.refresh()
        return False

    def clear_saved_for(self,p,force=False):
        if not force and not self.store.remembered(p): return True
        try: self.store.set_remembered(p,False)
        except OSError:
            self.alert("Could not disable saved password reuse","Check permissions on ServerHarbor's local settings."); return False
        # Secret Service may prompt to unlock. Keep cleanup off the UI thread.
        def remove():
            try:
                self.keyring.clear(p)
            except HarborError:
                GLib.idle_add(self.alert,"Keyring cleanup incomplete","Automatic reuse is disabled. Remove the old entry manually in your desktop keyring manager.")
        if self.keyring is not None: self.pool.submit(remove)
        return True

    def forget_password(self):
        p=self.selected
        if not p or self.busy or self.auth_prompt: return
        def forget():
            self.passwords.pop(p.id,None); self.sudo_passwords.pop(p.id,None)
            self.credential_status.pop(p.id,None)
            disabled=self.clear_saved_for(p,force=True)
            self.select_server(self.servers_list,self.servers_list.get_selected_row(),False)
            self.bottom.set_text("Saved password reuse disabled; reconnect to sign in again." if disabled else "Could not disable saved password reuse; check local permissions.")
            self.update_controls()
        self.confirm("Forget the saved SSH password?","This disables automatic reuse and requests deletion from the desktop keyring. It does not change your server password.",forget,"Forget",True)

    def disconnect(self):
        if not self.selected or self.busy or self.auth_prompt: return
        self.passwords.pop(self.selected.id,None); self.sudo_passwords.pop(self.selected.id,None)
        self.credential_status.pop(self.selected.id,None)
        self.select_server(self.servers_list,self.servers_list.get_selected_row(),False)
        self.bottom.set_text("Disconnected. Session credentials cleared; saved keyring password retained.")

    def render_empty(self):
        if not self.selected:
            self.server_title.set_text("Your servers"); self.server_sub.set_text("Add a Linux server to begin."); self.status.set_text("Not connected")
        clear(self.overview)
        self.release_dashboard_css("sh-dashboard-live")
        self.overview_error=None
        self.auto_switch=None
        hero=box(css="card",spacing=8); self.overview.append(hero)
        if self.selected and not self.profile_allowed(self.selected):
            hero.append(label("Profile preserved • Pro required","heading"))
            hero.append(label("Free can manage the first two saved servers. Your other profiles and history stay saved until Pro is active again.","muted",True))
            hero.append(button("View Pro plans",self.open_billing,"suggested-action"))
        elif self.selected:
            hero.append(label("Ready to connect","heading"))
            trusted=self.store.trusted(self.selected)
            hero.append(label("Connect to load server metrics and management tools." if trusted else
                              "First connection requires checking the server's SSH host key.","muted",True))
            hero.append(button("Connect",self.refresh,"suggested-action"))
            hero.append(label("SSH key authentication is attempted first. If rejected, sign in with your server password.","muted",True))
            if self.pro: hero.append(button("Edit dashboard",self.customize_dashboard))
        else:
            hero.append(label("Manage your Linux servers","heading"))
            hero.append(label("Monitor CPU, memory and disks. Inspect systemd services and Docker containers, and run remote commands over SSH.","muted",True))
            hero.append(button("Add your first server",self.add_server,"suggested-action"))
            if self.pro: hero.append(button("Edit dashboard",self.customize_dashboard))
        for panel,title,desc in [(self.services,"Systemd services","Refresh this tab after verifying a server."),(self.containers,"Docker containers","Refresh this tab after verifying a server.")]:
            clear(panel); panel.append(label(title,"heading")); panel.append(label(desc,"muted",True))
        if hasattr(self,"output"): self.output.get_buffer().set_text("")
        if hasattr(self,"entry"): self.entry.set_text("")
        self.render_history()
        self.render_setup()
        self.render_guard()
        self.render_recovery()
        self.update_controls()

    def update_controls(self):
        p=self.selected
        allowed=self.profile_allowed(p)
        trusted=bool(allowed and self.store.trusted(p))
        idle=not self.busy and not self.auth_prompt
        if not idle:
            release_focus(self.sidebar)
            release_focus(self.refresh_btn)
        self.add_btn.set_sensitive(idle and not self.load_error and (self.pro or len(self.servers)<FREE_LIMIT))
        self.plan_label.set_text(f"Pro{' preview' if self._preview else ''} • {len(self.servers)} / unlimited" if self.pro else f"Free • {len(self.servers)} / {FREE_LIMIT} servers"+(" (extra profiles saved)" if len(self.servers)>FREE_LIMIT else ""))
        self.servers_list.set_sensitive(idle)
        row=self.servers_list.get_row_at_index(0); i=0
        while row is not None:
            row.lock_badge.set_visible(not self.profile_allowed(row.profile)); i+=1; row=self.servers_list.get_row_at_index(i)
        self.edit_btn.set_sensitive(bool(p and idle and not self.load_error))
        self.remove_btn.set_sensitive(bool(p and idle and not self.load_error))
        self.trust_btn.set_sensitive(bool(p and allowed and idle and not trusted))
        self.password_btn.set_sensitive(trusted and idle)
        self.disconnect_btn.set_sensitive(bool(p and idle and (self.connected or p.id in self.passwords or p.id in self.sudo_passwords)))
        self.server_options.set_sensitive(bool(p and idle))
        self.forget_btn.set_sensitive(bool(p and idle))
        credential=(self.credential_status.get(p.id) or ("Saved password • not checked" if self.store.remembered(p) else
                    "Session-only password" if p.id in self.passwords else "SSH key or password")) if p else "SSH key or password"
        self.credential_label.set_text(credential)
        self.refresh_btn.set_label("Refresh" if self.connected else "Connect")
        self.refresh_btn.set_sensitive(bool(p and allowed and idle and (not self.connected or self.stack.get_visible_child_name() in ("overview","migration","assistant","recovery","guard","time_machine","services","containers","setup","files","updates","history"))))
        if hasattr(self,"run_btn"): self.run_btn.set_sensitive(trusted and idle and self.connected)
        if hasattr(self,"setup_page"): self.setup_page.set_sensitive(idle)
        for panel in (self.files_page,self.compose_page,self.updates_page,self.guard_page,self.time_machine_page,self.recovery_page,self.assistant_page):
            if not idle: release_focus(panel)
            panel.set_sensitive(idle)
        if getattr(self,"auto_switch",None): self.auto_switch.set_sensitive(trusted and idle)
        if self.busy: self.status.set_text("Working…")

    def work(self,fn,done,on_auth=None,on_error=None):
        if self.busy or self.auth_prompt: return
        if self.selected and not self.profile_allowed(self.selected): return self.alert("Pro required","This saved server is outside the two Free slots.")
        self.busy=True; self.update_controls(); self.bottom.set_text("Contacting server…")
        f=self.pool.submit(fn)
        def finish():
            if self.closed: return False
            self.busy=False
            try:
                value=f.result()
                self.status.set_text("Ready")
                self.bottom.set_text("Completed")
                done(value)
            except AuthenticationError as e:
                self.connected=False
                self.auto=False
                if self.selected:
                    self.passwords.pop(self.selected.id,None)
                    self.sudo_passwords.pop(self.selected.id,None)
                    self.credential_status[self.selected.id]="Saved sign-in needs attention" if self.store.remembered(self.selected) else "Sign-in required"
                self.status.set_text("Sign-in required"); self.bottom.set_text(str(e))
                if on_error: on_error("SSH sign-in required. Connect or sign in again.")
                if on_auth: on_auth()
                else: self.alert("SSH sign-in required","Reconnect before retrying the action. The action will not be automatically repeated.")
            except RemoteCommandError as e:
                if self.selected and sudo_needs_password(e.result): self.sudo_passwords.pop(self.selected.id,None)
                self.status.set_text("Connected" if self.connected else "Ready"); self.bottom.set_text("Remote command failed; see details.")
                if on_error: on_error(str(e))
                else: self.alert("Remote command failed",str(e))
            except Exception as e:
                self.connected=False
                self.auto=False
                if self.selected and self.credential_status.get(self.selected.id)=="Signing in…":
                    self.credential_status[self.selected.id]="Sign-in not confirmed"
                self.status.set_text("Error"); self.bottom.set_text(str(e)[:500])
                if on_error: on_error(str(e))
                else: self.alert("Operation failed",str(e)[:4000])
                if not isinstance(e,HarborError): traceback.print_exc()
            self.update_controls()
            # The user may have switched tabs while the previous job was running.
            if self.stack.get_visible_child_name()=="assistant": self.render_assistant()
            GLib.idle_add(self.load_visible_inventory)
            return False
        f.add_done_callback(lambda _: GLib.idle_add(finish))

    def verify_key(self):
        p=self.selected
        if not p or self.store.trusted(p) or self.busy or self.auth_prompt: return
        def display(candidate):
            def pin():
                if self.selected!=p: return
                try:
                    self.store.trust(p,candidate); self.status.set_text("Host key pinned")
                    self.bottom.set_text("Host key saved. Connecting…"); self.update_controls()
                    self.stack.set_visible_child_name("overview"); self.refresh()
                except (HarborError,OSError) as e: self.alert("Could not save host key",e)
            self.status.set_text("Verification required")
            self.confirm("Verify SSH host key",
              f"{p.destination}\n{candidate.algorithm}\n{candidate.fingerprint}\n\n"
              "Compare this fingerprint with the server's SSH public host key using a trusted console or administrator. "
              "Only continue if the fingerprints match. This key will be pinned; unexpected changes are rejected.",
              pin,"Fingerprint matches")
        self.work(lambda:scan_key(p),display)

    def request_password(self,p,retry):
        if self.selected!=p or self.closed or not self.store.trusted(p) or self.auth_prompt: return
        self.auth_prompt=True; self.update_controls()
        d=Adw.MessageDialog(transient_for=self,modal=True,heading="Sign in to "+p.name,
            body=f"{p.destination}\nEnter your normal SSH password. Remembering is optional; the app checks that your desktop keyring actually saved it.")
        field=Gtk.PasswordEntry(placeholder_text="Server password",show_peek_icon=True)
        content=box(spacing=8); content.append(field)
        remember=Gtk.CheckButton(label="Remember password",active=self.store.remembered(p))
        remember.set_sensitive(bool(self.keyring and self.keyring.available) or self.store.remembered(p))
        content.append(remember)
        if self.credential_status.get(p.id): content.append(label(self.credential_status[p.id],"muted",True))
        if not self.keyring or not self.keyring.available:
            content.append(label("Desktop keyring unavailable; sign-in is session-only.","muted",True))
        d.set_extra_child(content); d.add_response("cancel","Cancel"); d.add_response("login","Sign in")
        d.set_close_response("cancel"); d.set_default_response("login")
        d.set_response_appearance("login",Adw.ResponseAppearance.SUGGESTED)
        d.set_response_enabled("login",False)
        field.connect("changed",lambda *_: d.set_response_enabled("login",bool(field.get_text())))
        def response(_d,r):
            self.auth_prompt=False
            pw=field.get_text() if r=="login" else None
            field.set_text("")
            self.update_controls()
            if pw and self.selected==p:
                choice=bool(remember.get_active())
                self.credential_status[p.id]="Signing in…"
                # Verify the first login and commit its credential preference
                # before starting any metrics or other dashboard requests.
                def signed_in(note):
                    if self.selected!=p: return
                    self.passwords[p.id]=pw
                    self.credential_status[p.id]=note
                    self.connected=True
                    self.update_controls()
                    retry()
                self.work(lambda:first_sign_in(self.keyring,self.store,p,pw,choice),signed_in,
                          lambda:self.request_password(p,retry))
            else:
                self.status.set_text("Sign-in required"); self.bottom.set_text("Sign-in cancelled.")
        d.connect("response",response); d.present()

    def password_login(self):
        p=self.selected
        if not p or not self.store.trusted(p) or self.busy or self.auth_prompt: return
        self.passwords.pop(p.id,None)
        self.connected=False; self.auto=False
        self.stack.set_visible_child_name("overview")
        self.request_password(p,lambda: self.start_overview(p))

    def remote_job(self,p,command,transform,done,safe_retry=False,on_error=None,sudo_password=None):
        if not p or self.selected!=p: return
        password=self.passwords.get(p.id)
        lookup_note=None
        prior_status=self.credential_status.get(p.id)
        def operation():
            nonlocal lookup_note
            pw,lookup_note=resolve_password(self.keyring,self.store,p,password)
            kwargs={"password":pw}
            if sudo_password is not None: kwargs["sudo_password"]=sudo_password
            result=run_remote(p,self.store,command,**kwargs)
            note=lookup_note
            if pw is not None and lookup_note:
                note="Saved password • sign-in successful"
            elif pw is not None and not prior_status:
                note="Session-only password"
            return transform(result),pw,note
        def completed(payload):
            value,pw,note=payload
            if pw is not None: self.passwords[p.id]=pw
            if note: self.credential_status[p.id]=note
            self.connected=True
            done(value)
        def auth_retry():
            if lookup_note and lookup_note!="Saved password retrieved":
                self.credential_status[p.id]=lookup_note
            self.request_password(p,lambda: self.remote_job(p,command,transform,done,safe_retry=True,on_error=on_error,sudo_password=sudo_password))
        self.work(operation,completed,auth_retry if safe_retry else None,on_error)

    def fetch(self,command,done,safe_retry=False,on_error=None,sudo_password=None):
        p=self.selected
        if p: self.remote_job(p,command,lambda result: result,done,safe_retry,on_error,sudo_password)

    def request_admin_password(self,p,callback,allow_passwordless=False):
        if not p or self.selected!=p or self.busy or self.auth_prompt: return
        self.auth_prompt=True; self.update_controls()
        d=Adw.MessageDialog(transient_for=self,modal=True,heading="Administrator authorization",
           body=f"{p.destination}\nEnter your server account's sudo password. This is separate from SSH sign-in, stays in memory only for this session, and is never saved to the keyring.")
        field=Gtk.PasswordEntry(placeholder_text="sudo password",show_peek_icon=True)
        d.set_extra_child(field); d.add_response("cancel","Cancel")
        if allow_passwordless: d.add_response("nopass","Use passwordless sudo")
        d.add_response("login","Authorize"); d.set_response_appearance("login",Adw.ResponseAppearance.SUGGESTED)
        d.set_default_response("login"); d.set_close_response("cancel"); d.set_response_enabled("login",False)
        field.connect("changed",lambda *_:d.set_response_enabled("login",bool(field.get_text())))
        def response(_d,r):
            self.auth_prompt=False
            pw=field.get_text() if r=="login" else None
            field.set_text(""); self.update_controls()
            if self.selected!=p: return
            if pw and r=="login":
                if len(pw.encode("utf-8"))>4095 or any(c in pw for c in ("\n","\r","\x00")):
                    self.alert("Invalid password","Use a password without line breaks."); return
                self.sudo_passwords[p.id]=pw; callback()
            elif r=="nopass" and allow_passwordless:
                self.sudo_passwords.pop(p.id,None); callback()
            else: self.bottom.set_text("Administrator authorization cancelled.")
        d.connect("response",response); d.present()

    def start_overview(self,p):
        def transform(result):
            code,out,err=result
            if code:
                return None,f"Metric collection exited with status {code}.",out,err
            try:
                snap=parse_metrics(out)
            except HarborError as exc:
                return None,str(exc),out,err
            if self.pro:
                self.store.record(p,snap)
            return snap,None,out,err
        def failure_card(error,out="",err=""):
            if self.snapshot is None:
                clear(self.overview)
            elif self.overview_error is not None and self.overview_error.get_parent()==self.overview:
                self.overview.remove(self.overview_error)
            self.auto=False
            if self.auto_switch is not None: self.auto_switch.set_active(False)
            failure=box(css="card",spacing=8)
            failure.append(label("Overview data unavailable","section"))
            failure.append(label(error,"warning",True,selectable=True))
            if self.snapshot is not None:
                failure.append(label("Showing the last successful snapshot below. Automatic refresh was paused.","muted",True))
            if out.strip() or err.strip():
                failure.append(label(("Standard error:\n"+err[:4000]+"\n" if err.strip() else "")+
                                     ("Standard output:\n"+out[:7000] if out.strip() else ""),
                                     "muted",True,selectable=True))
            failure.append(button("Retry overview",self.refresh))
            self.overview_error=failure
            self.overview.prepend(failure)
        def rendered(result):
            snap,error,out,err=result
            if snap is not None:
                self.render_snapshot(snap); return
            self.status.set_text("Connected")
            self.bottom.set_text("SSH connected • metric collection failed")
            failure_card(error,out,err)
        self.remote_job(p,METRIC_COMMAND,transform,rendered,safe_retry=True,on_error=failure_card)

    def load_inventory(self,kind,elevated=None):
        if not self.selected or not self.connected or self.busy or self.auth_prompt: return
        if elevated is None: elevated=kind in self.admin_inventory
        if not elevated: self.admin_inventory.discard(kind)
        panel=self.services if kind=="services" else self.containers
        clear(panel)
        panel.append(label("Systemd services" if kind=="services" else "Docker containers","heading"))
        panel.append(label("Loading from server…" if not elevated else "Loading with authorized sudo access…","muted",True))
        callback=self.render_services if kind=="services" else self.render_docker
        def unavailable(error):
            clear(panel)
            panel.append(label("Systemd services" if kind=="services" else "Docker containers","heading"))
            card=box(css="card",spacing=8)
            card.append(label("SSH request did not complete","section"))
            card.append(label(error,"warning",True,selectable=True))
            card.append(button("Reconnect",self.refresh,"suggested-action"))
            panel.append(card)
        pw=self.sudo_passwords.get(self.selected.id) if elevated else None
        def rendered(result):
            if elevated and sudo_needs_password(result): self.sudo_passwords.pop(self.selected.id,None)
            callback(result,elevated,pw is not None)
        self.fetch(inventory_command(kind,elevated,pw is not None),rendered,safe_retry=True,on_error=unavailable,sudo_password=pw)

    def retry_elevated(self,kind):
        if not self.selected or not self.connected or self.busy or self.auth_prompt: return
        self.confirm("Retry with administrator access?",
                     "This sends the same read-only inventory command with sudo -n. It will work only if the remote account is already authorized for non-interactive sudo. No remote permissions are changed.",
                     lambda: self.load_inventory(kind,True),"Retry with sudo")

    def refresh(self):
        p=self.selected
        if not self.profile_allowed(p) or self.busy or self.auth_prompt: return
        if not self.store.trusted(p):
            self.verify_key(); return
        page=self.stack.get_visible_child_name()
        if not self.connected:
            self.stack.set_visible_child_name("overview")
            self.start_overview(p)
        elif page in ("services","containers"): self.load_inventory(page)
        elif page=="setup": self.check_setup()
        elif page=="migration": self.render_migration()
        elif page=="assistant":
            if self.pro: self.scan_assistant()
            else: self.render_assistant()
        elif page=="recovery":
            if self.pro: self.scan_recovery()
            else: self.render_recovery()
        elif page=="guard": self.scan_guard()
        elif page=="time_machine": self.render_time_machine()
        elif page=="files": self.browse_files(self.file_path)
        elif page=="updates": self.scan_packages()
        elif page=="history":
            if self.pro: self.render_history()
            else: self.stack.set_visible_child_name("overview")
        elif page=="overview": self.start_overview(p)

    def tick(self):
        if self.closed: return False
        if self.pro and self.guard_auto and self.connected and self.profile_allowed(self.selected) and self.stack.get_visible_child_name()=="guard" and time.monotonic()>=self.guard_next and not self.busy and not self.auth_prompt:
            self.scan_guard()
        if not getattr(self,"dashboard_editor",None) and self.auto and self.connected and self.selected and self.store.trusted(self.selected) and not self.busy and not self.auth_prompt and self.stack.get_visible_child_name()=="overview": self.refresh()
        return True

    def metric_card(self,title,value,subtitle,fraction):
        c=box(spacing=8,css="card"); c.set_hexpand(True)
        c.append(label(title,"muted")); c.append(label(value,"metric")); c.append(label(subtitle,"muted",True))
        if fraction is not None:
            bar=Gtk.ProgressBar(fraction=max(0,min(1,fraction)))
            c.append(bar)
        return c

    def render_snapshot(self,s):
        self.snapshot=s; clear(self.overview); self.overview_error=None
        self.status.set_text("Connected")
        self.loaded_pages.add("overview")
        self.bottom.set_text("Updated "+datetime.datetime.now().strftime("%H:%M:%S"))
        self.auto_switch=None
        if self.pro: self.overview.append(button("Edit dashboard",self.customize_dashboard))
        canvas=box(spacing=0); self.overview.append(canvas)
        document=dashboard_for(self.store.root,self.pro,self.selected.id if self.selected else None)
        self.render_dashboard(canvas,s,document)
        self.render_guard()
        self.render_recovery()
        if self.stack.get_visible_child_name()=="migration": self.render_migration()

    def render_filesystems(self,panel,s):
        panel.append(label("Filesystems","section"))
        diskpanel=box(css="card",spacing=5); panel.append(diskpanel)
        if not s.disks: diskpanel.append(label("No eligible filesystems returned.","muted"))
        for i,d in enumerate(s.disks):
            if i: diskpanel.append(Gtk.Separator())
            row=box(False,12,css="record"); names=box(spacing=3); names.set_hexpand(True)
            names.append(label(d.mount,"section",True)); names.append(label(f"{d.device} • {gib(d.used_kib)} used of {gib(d.total_kib)}","muted",True))
            row.append(names); right=box(spacing=4); right.set_size_request(145,-1); right.append(label(f"{d.percent}%  •  {gib(d.available_kib)} free","muted"))
            right.append(Gtk.ProgressBar(fraction=max(0,min(1,d.percent/100)))); row.append(right); diskpanel.append(row)

    def operation_result(self,result):
        rc,out,err=result
        self.status.set_text("Connected")
        self.bottom.set_text("Remote action completed" if rc==0 else f"Remote action failed (exit {rc}); SSH remains connected")
        self.alert(f"Exit code {rc}",(out+("\n"+err if err else "") or "No output")[-10000:])

    def action(self,kind,action,name,identifier):
        p=self.selected
        if not p or self.busy or self.auth_prompt or not self.connected: return
        page="services" if kind=="service" else "containers"
        elevated=page in self.admin_inventory
        pw=self.sudo_passwords.get(p.id) if elevated else None
        try:
            cmd=elevated_action(page,action,identifier,pw is not None) if elevated else (service_command(action,identifier) if kind=="service" else docker_command(action,identifier))
        except HarborError as exc: self.alert("Invalid action",exc); return
        def go():
            def complete(result):
                if elevated and sudo_needs_password(result):
                    self.sudo_passwords.pop(p.id,None)
                    self.alert("Administrator authorization required","Refresh the inventory and enter the sudo password, then explicitly retry the action.")
                else: self.operation_result(result)
            if self.selected==p: self.fetch(cmd,complete,sudo_password=pw)
        if action in ("start","stop","restart") or elevated:
            privilege=" Uses confirmed sudo access with existing server authorization." if elevated else " Server permissions are required."
            self.confirm(f"{action.title()} {name}?",f"This sends a remote {action} request to {p.name}."+privilege+
                         (" It may interrupt workloads." if action in ("start","stop","restart") else ""),
                         go,action.title(),action in ("stop","restart"))
        else: go()

    def render_inventory_error(self,panel,kind,result,elevated=False,parse_error=None,password=False):
        failure=inventory_failure(kind,result,elevated,parse_error,password)
        self.loaded_pages.add(kind)  # a failed attempt is not retried on every tab switch
        self.status.set_text("Connected")
        self.bottom.set_text(f"{'Services' if kind=='services' else 'Containers'} unavailable • SSH connected • exit {result[0]}")
        card=box(css="card",spacing=8)
        card.append(label(failure.title,"section"))
        card.append(label(failure.guidance,"muted",True))
        card.append(label("Remote command details","section"))
        details=Gtk.TextView(editable=False,monospace=True,wrap_mode=Gtk.WrapMode.WORD_CHAR)
        details.get_buffer().set_text(failure.details)
        details.add_css_class("console")
        area=scroll(details); area.set_size_request(-1,180); card.append(area)
        actions=box(False,8)
        actions.append(button("Retry",lambda:self.load_inventory(kind,elevated),"suggested-action"))
        if failure.offer_sudo: actions.append(button("Retry with sudo -n",lambda:self.retry_elevated(kind)))
        if failure.offer_sudo or (elevated and sudo_needs_password(result)):
            actions.append(button("Enter sudo password",lambda:self.request_admin_password(self.selected,lambda:self.load_inventory(kind,True)),"suggested-action"))
        if elevated: actions.append(button("Use normal access",lambda:self.load_inventory(kind,False)))
        card.append(actions); panel.append(card)

    def render_services(self,result,elevated=False,password=False):
        rc,out,err=result; clear(self.services); self.services.append(label("Systemd services","heading"))
        if rc:
            self.render_inventory_error(self.services,"services",result,elevated,password=password); return
        try: rows=parse_services(out)
        except Exception as exc:
            self.render_inventory_error(self.services,"services",result,elevated,str(exc),password); return
        # A nonempty unrecognized response must not masquerade as an empty list.
        if out.strip() and not rows:
            self.render_inventory_error(self.services,"services",result,elevated,"No recognizable systemd service rows.",password); return
        self.loaded_pages.add("services")
        if elevated: self.admin_inventory.add("services")
        else: self.admin_inventory.discard("services")
        self.services.append(label(f"{len(rows)} loaded services • {sum(r['active']=='active' for r in rows)} active","muted"))
        if elevated:
            self.services.append(label("Using authorized sudo access","warning"))
            self.services.append(button("Use normal access",lambda: self.load_inventory("services",False)))
        self.render_records(self.services,rows,"service")
        self.status.set_text("Connected"); self.bottom.set_text(f"Services updated • {len(rows)} entries")

    def render_docker(self,result,elevated=False,password=False):
        rc,out,err=result; clear(self.containers); self.containers.append(label("Docker containers","heading"))
        if rc:
            self.render_inventory_error(self.containers,"containers",result,elevated,password=password); return
        try: rows=parse_docker(out)
        except HarborError as exc:
            self.render_inventory_error(self.containers,"containers",result,elevated,str(exc),password); return
        self.loaded_pages.add("containers")
        if elevated: self.admin_inventory.add("containers")
        else: self.admin_inventory.discard("containers")
        self.containers.append(label(f"{len(rows)} containers • {sum(r['state']=='running' for r in rows)} running","muted"))
        if elevated:
            self.containers.append(label("Using authorized sudo access","warning"))
            self.containers.append(button("Use normal access",lambda: self.load_inventory("containers",False)))
        self.render_records(self.containers,rows,"container")
        self.status.set_text("Connected"); self.bottom.set_text(f"Containers updated • {len(rows)} entries")

    def render_records(self,panel,rows,kind):
        search=Gtk.SearchEntry(placeholder_text="Filter by name or status"); panel.append(search)
        records=box(css="card",spacing=4); panel.append(records)
        def show(*_):
            q=search.get_text().casefold(); clear(records)
            matched=[r for r in rows if q in " ".join(r.values()).casefold()]
            if not matched: records.append(label("No matching entries.","muted"))
            for i,r in enumerate(matched):
                if i: records.append(Gtk.Separator())
                line=box(False,8,css="record")
                title=r["name"]; status=r["active"] if kind=="service" else r["status"]
                subtitle=r["description"] if kind=="service" else r["image"]+"  "+r["ports"]
                info=box(spacing=3); info.set_hexpand(True)
                info.append(label(title,"section",True))
                info.append(label(subtitle,"muted",True))
                info.append(label(status,"good" if status=="active" or r.get("state")=="running" else "muted",True))
                line.append(info)
                for act in ("start","stop","restart","logs"):
                    b=button(act.title(),lambda a=act,n=title,ident=(title if kind=="service" else r["id"]): self.action(kind,a,n,ident))
                    b.set_valign(Gtk.Align.CENTER); line.append(b)
                records.append(line)
        search.connect("search-changed",show); show()

    def render_setup(self,error=None,report=None):
        clear(self.setup_page)
        self.setup_page.append(label("Server setup","heading"))
        self.setup_page.append(label("Review exactly what will be installed or created before running anything on the selected server.","muted",True))
        check=button("Check server",self.check_setup,"suggested-action"); check.set_sensitive(self.connected and not self.busy and not self.auth_prompt)
        self.setup_page.append(check)
        probe=self.setup_probe
        if error: self.setup_page.append(label(error,"warning",True,selectable=True))
        if probe:
            summary=box(css="card",spacing=5)
            summary.append(label(f"{probe.os_id} {probe.version}","section"))
            summary.append(label(f"Docker CLI: {'installed' if probe.docker else 'not detected'}  •  Compose: {'installed' if probe.compose else 'not detected'}  •  Local Docker socket: {'present' if probe.socket else 'not found'}","muted",True))
            self.setup_page.append(summary)
        cards=[
            ("Docker + Compose","Install distribution packages on a fresh Ubuntu 24.04 server. Existing Docker installations are not replaced.",
                self.setup_docker,bool(probe and probe.fresh_ubuntu)),
            ("Portainer CE","Deploy the LTS image with HTTPS, persistent data and an explicit network binding. Existing Portainer deployments are protected.",
                self.setup_portainer,bool(probe and probe.docker and probe.socket)),
            ("Deploy a container","Create a container from a trusted image with an optional host port. Loopback-only by default.",
                self.setup_container,bool(probe and probe.docker and probe.socket)),
            ("Create Docker volume","Create a named persistent storage volume without overwriting an existing volume.",
                self.setup_volume,bool(probe and probe.docker and probe.socket)),
        ]
        for title,description,action,available in cards:
            item=box(css="card",spacing=7)
            item.append(label(title,"section")); item.append(label(description,"muted",True))
            launch=button("Configure",action); launch.set_sensitive(available and self.connected and not self.busy and not self.auth_prompt)
            item.append(launch)
            if not available:
                reason="Connect and check the server first." if probe is None else ("Requires fresh Ubuntu 24.04 with systemd and no Docker." if title=="Docker + Compose" else "Requires the standard local Docker CLI and socket.")
                item.append(label(reason,"muted",True))
            self.setup_page.append(item)
        if report:
            result=box(css="card",spacing=8)
            result.append(label("Setup finished" if report.success else "Setup stopped","section"))
            result.append(label(f"{report.completed} steps completed. "+("Review the output and next steps." if report.success else "Inspect server state before retrying. No destructive cleanup was attempted."),"good" if report.success else "warning",True))
            view=Gtk.TextView(editable=False,monospace=True,wrap_mode=Gtk.WrapMode.WORD_CHAR)
            view.add_css_class("console"); view.get_buffer().set_text(report.text[-45000:])
            area=scroll(view); area.set_size_request(-1,260); result.append(area)
            self.setup_page.prepend(result)

    def check_setup(self):
        if not self.selected or not self.connected or self.busy or self.auth_prompt or self.smoke: return
        self.setup_probe=None
        self.render_setup("Checking server capabilities…")
        def done(result):
            self.loaded_pages.add("setup")
            rc,out,err=result
            if rc:
                self.render_setup(f"Read-only setup check failed (exit {rc}): "+err[:3000]); return
            try: self.setup_probe=parse_probe(out)
            except HarborError as exc: self.render_setup(str(exc)+"\n"+out[:3000]); return
            self.render_setup()
            self.status.set_text("Connected"); self.bottom.set_text("Server capabilities updated.")
        self.fetch(PROBE_COMMAND,done,safe_retry=True,on_error=lambda error:self.render_setup(error))

    def setup_docker(self):
        try: self.confirm_setup(docker_install_plan(self.setup_probe))
        except (HarborError,AttributeError) as exc: self.alert("Docker setup unavailable",str(exc))

    def setup_portainer(self):
        if not self.setup_probe or not self.setup_probe.docker or not self.setup_probe.socket: return
        dialog=Adw.MessageDialog(transient_for=self,modal=True,heading="Configure Portainer CE",
            body="The default HTTPS listener is reachable only on the remote server. For LAN access, explicitly enable the all-interface binding and protect the port.")
        form=box(spacing=8); form.append(label("HTTPS host port"))
        port=Gtk.Entry(text="9443",input_purpose=Gtk.InputPurpose.DIGITS); form.append(port)
        expose=Gtk.CheckButton(label="Expose on all IPv4 network interfaces",active=False); form.append(expose)
        form.append(label("The Docker socket gives Portainer broad control over the server. Do not forward its port to the internet.","warning",True))
        dialog.set_extra_child(form); dialog.add_response("cancel","Cancel"); dialog.add_response("review","Review commands")
        dialog.set_close_response("cancel"); dialog.set_response_appearance("review",Adw.ResponseAppearance.SUGGESTED)
        def response(_d,r):
            if r=="review":
                try: self.confirm_setup(portainer_plan(port.get_text(),expose.get_active()))
                except HarborError as e: self.alert("Invalid setup",e)
        dialog.connect("response",response); dialog.present()

    def setup_container(self):
        if not self.setup_probe or not self.setup_probe.docker or not self.setup_probe.socket: return
        d=Adw.MessageDialog(transient_for=self,modal=True,heading="Configure container",
            body="Choose a trusted image. No host mounts or privileged mode are configured.")
        form=box(spacing=6)
        fields={}
        for key,name,example in (("name","Container name","my-web-app"),("image","Image reference","nginx:stable-alpine"),("host","Host port (optional)","8080"),("target","Container port (optional)","80")):
            form.append(label(name)); e=Gtk.Entry(placeholder_text=example); fields[key]=e; form.append(e)
        expose=Gtk.CheckButton(label="Expose port on all IPv4 interfaces",active=False); form.append(expose)
        d.set_extra_child(form); d.add_response("cancel","Cancel"); d.add_response("review","Review commands")
        d.set_close_response("cancel"); d.set_response_appearance("review",Adw.ResponseAppearance.SUGGESTED)
        def response(_d,r):
            if r=="review":
                try:self.confirm_setup(container_plan(*(fields[k].get_text() for k in ("name","image","host","target")),network=expose.get_active()))
                except HarborError as e:self.alert("Invalid setup",e)
        d.connect("response",response); d.present()

    def setup_volume(self):
        if not self.setup_probe or not self.setup_probe.docker or not self.setup_probe.socket: return
        d=Adw.MessageDialog(transient_for=self,modal=True,heading="Create named volume",body="Existing data volumes will not be modified.")
        field=Gtk.Entry(placeholder_text="app_data"); d.set_extra_child(field)
        d.add_response("cancel","Cancel"); d.add_response("review","Review commands")
        d.set_close_response("cancel"); d.set_response_appearance("review",Adw.ResponseAppearance.SUGGESTED)
        def response(_d,r):
            if r=="review":
                try:self.confirm_setup(volume_plan(field.get_text()))
                except HarborError as e:self.alert("Invalid setup",e)
        d.connect("response",response); d.present()

    def confirm_setup(self,plan):
        p=self.selected
        if not p or not self.connected or self.busy or self.auth_prompt: return
        d=Adw.MessageDialog(transient_for=self,modal=True,heading=plan.title,body=f"Server: {p.name} ({p.destination})\n\n{plan.summary}")
        form=box(spacing=9)
        admin=Gtk.CheckButton(label="Use existing sudo administrator authorization",
                   active=plan.requires_admin or "containers" in self.admin_inventory or p.id in self.sudo_passwords)
        admin.set_sensitive(not plan.requires_admin); form.append(admin)
        form.append(label("Commands to be executed","section"))
        preview=Gtk.TextView(editable=False,monospace=True,wrap_mode=Gtk.WrapMode.WORD_CHAR)
        area=scroll(preview); area.set_size_request(400,235); form.append(area)
        def preview_update(*_):
            preview.get_buffer().set_text("\n\n".join(f"{i+1}. {step.title}\n"+setup_command(step,admin.get_active(),p.id in self.sudo_passwords)
                                                  for i,step in enumerate(plan.steps)))
        admin.connect("toggled",preview_update); preview_update()
        form.append(label("If a sudo password is entered, the same approved commands use a separate sudo validation step. Installation and image downloads can take several minutes. If a step fails, setup stops and earlier changes may remain.","muted",True))
        d.set_extra_child(form); d.add_response("cancel","Cancel"); d.add_response("run","Run setup")
        d.set_close_response("cancel"); d.set_default_response("cancel"); d.set_response_appearance("run",Adw.ResponseAppearance.SUGGESTED)
        def response(_d,r):
            if r!="run" or self.selected!=p: return
            elevated=admin.get_active()
            if elevated and p.id not in self.sudo_passwords:
                self.request_admin_password(p,lambda:self.run_setup(p,plan,True),allow_passwordless=True)
            else: self.run_setup(p,plan,elevated)
        d.connect("response",response); d.present()

    def run_setup(self,p,plan,admin):
        if self.selected!=p or not self.connected or self.busy or self.auth_prompt or self.smoke: return
        if plan.requires_admin and not admin: return
        login=self.passwords.get(p.id)
        sudo=self.sudo_passwords.get(p.id) if admin else None
        self.setup_page.prepend(label("Running approved setup. Stay connected; do not close the app during package installation.","warning",True))
        def operation():
            if plan.kind=="docker":
                rc,out,err=run_remote(p,self.store,PROBE_COMMAND,password=login)
                if rc: raise HarborError("Setup preflight failed; no install was attempted.")
                docker_install_plan(parse_probe(out))
            def runner(step):
                result=run_remote(p,self.store,setup_command(step,admin,sudo is not None),
                    timeout=step.timeout,password=login,sudo_password=sudo)
                return result
            def progress(i,n,title):
                def update():
                    if not self.closed: self.bottom.set_text(f"Setup {i}/{n}: {title}…")
                    return False
                GLib.idle_add(update)
            return execute_plan(plan,runner,progress)
        def done(report):
            self.status.set_text("Connected" if report.success else "Review setup")
            self.bottom.set_text("Setup finished." if report.success else "Setup stopped; check details.")
            if not report.success and admin: self.sudo_passwords.pop(p.id,None)
            self.loaded_pages.discard("containers"); self.loaded_pages.discard("services")
            if plan.kind=="docker": self.setup_probe=None
            self.render_setup(report=report)
        self.work(operation,done,on_error=lambda error:self.render_setup(error))

    def build_command(self):
        self.command.append(label("Remote command runner","heading"))
        self.command.append(label("Run a non-interactive shell command as the selected SSH user. Commands are not saved locally; output stays in this session. Review commands before sending.","muted",True))
        self.entry=Gtk.Entry(placeholder_text="e.g. hostnamectl")
        self.command.append(self.entry)
        self.run_btn=button("Run command",self.run_command,"suggested-action"); self.command.append(self.run_btn)
        self.output=Gtk.TextView(editable=False,monospace=True,wrap_mode=Gtk.WrapMode.WORD_CHAR)
        self.output.add_css_class("console")
        area=scroll(self.output); area.set_size_request(-1,280); self.command.append(area)

    def run_command(self):
        p=self.selected; cmd=self.entry.get_text().strip()
        if not p or not cmd or not self.connected or self.busy or self.auth_prompt: return
        def done(result):
            rc,out,err=result; self.output.get_buffer().set_text(f"Exit status: {rc}\n\n"+(out+"\n"+err)[-200000:])
            self.status.set_text("Connected")
            self.bottom.set_text(f"Command exit status: {rc}")
        self.confirm("Run remote command?",f"Server: {p.name}\n\n{cmd}\n\nThis executes exactly as entered with your remote account's permissions.",lambda: self.fetch(cmd,done) if self.selected==p else None,"Run")

    def render_history(self):
        clear(self.history)
        if not self.pro:
            self.history.append(label("ServerHarbor Pro","heading"))
            self.history.append(label("Monthly $5.99 • Annual $59.99 • Lifetime $79.99","muted",True))
            self.history.append(button("View plans & restore purchase",self.open_billing,"suggested-action"))
            for title,desc in [("Unlimited servers","Manage as many server profiles as needed."),("Custom dashboard","Choose, hide and reorder monitoring cards and columns."),("Compose stacks","Edit and deploy Docker Compose YAML."),("Maintenance","Check registry digests, refresh package lists and install selected upgrades."),("Monitoring history","Store previous CPU, memory, disk and load measurements locally."),("CSV export","Export saved readings for diagnostics and reporting."),("Fleet tools","Planned: multi-server overview, alerts and scheduled checks.")]:
                card=box(css="card",spacing=5); card.append(label(title,"section")); card.append(label(desc,"muted",True)); self.history.append(card)
            self.history.append(label("Free includes two servers, terminal, basic file management and package checks.","muted",True)); return
        self.history.append(label("Monitoring history","heading"))
        self.history.append(button("Manage Pro",self.open_billing))
        self.history.append(label("Last 1,000 successful overview samples per server.","muted",True))
        if not self.selected: return
        try: rows=self.store.history(self.selected)
        except HarborError as e: self.history.append(label(str(e),"warning",True)); return
        self.history.append(button("Export CSV",self.export_history))
        if not rows: self.history.append(label("No samples yet. Refresh the overview to capture a measurement.","muted")); return
        for r in reversed(rows[-80:]):
            c=box(css="card",spacing=5)
            c.append(label(datetime.datetime.fromtimestamp(r["time"]).strftime("%Y-%m-%d %H:%M:%S"),"section"))
            c.append(label(f"CPU {r['cpu']:.1f}%   •   RAM {r['memory']:.1f}%   •   Root {r['disk'] if r['disk'] is not None else 'N/A'}{'%' if r['disk'] is not None else ''}","muted")); self.history.append(c)

    def export_history(self):
        p=self.selected
        if not p or not self.pro: return
        dialog=Gtk.FileChooserNative(title="Export monitoring history",transient_for=self,
                      action=Gtk.FileChooserAction.SAVE,accept_label="Save",cancel_label="Cancel")
        dialog.set_current_name("serverharbor-history.csv")
        def response(d,r):
            if r==Gtk.ResponseType.ACCEPT:
                path=d.get_file().get_path()
                try:
                    if not path: raise HarborError("Choose a local file.")
                    if not self.pro: raise HarborError("Pro access expired.")
                    self.store.export_history(p,path); self.bottom.set_text("Monitoring history exported.")
                except (OSError,HarborError) as e: self.alert("Could not export",e)
            d.destroy()
        dialog.connect("response",response); dialog.show()

def populate_smoke(window):
    """Synthetic local-only fixtures for graphical checks, never remote data."""
    profile=Server.from_connection("UI test server","username@example.invalid")
    destination=Server.from_connection("UI test destination","username@destination.invalid")
    window.servers=[profile,destination] if window.pro else [profile]
    window.store.save(window.servers)
    window.rebuild_servers(profile.id)
    window.server_title.set_text("UI test • synthetic data")
    window.connected=True
    window.render_snapshot(Snapshot("example-host","Demo Linux","6.8.0",24.5,62.5,5242880,8388608,
        86400.0,"0.20 / 0.18 / 0.14",(Disk("/dev/example",104857600,52428800,52428800,50,"/"),)))
    window.render_services((0,"ssh.service loaded active running SSH server\ncron.service loaded active running Scheduler\n",""))
    window.render_docker((0,json.dumps({"ID":"123456789abc","Names":"example-container","Image":"example/image","Status":"Up 1 hour","State":"running","Ports":"8080/tcp"}),""))
    window.output.get_buffer().set_text("Synthetic command result; no remote command executed.")
    window.render_history()
    window.render_setup()
    from .harborguard import section
    window.guard_report={"metrics":{"status":"ok","scope":"normal","time":int(time.time()),"data":{"cpu":24.5,"memory":62.5,"disks":{"/":50}}},
        "services":section("services",0,"example.service loaded failed failed Example service"),
        "docker":section("docker",0,json.dumps({"ID":"123456789abc","Names":"example-container","Image":"example/image","State":"running","Status":"Up 1 hour (unhealthy)"}))}
    if window.pro:
        window.guard_report["listeners"]=section("listeners",0,"tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*")
        window.guard_report["packages"]=section("packages",0,"installed\texample\t1.0")
        window.save_guard_observation(profile,window.guard_report)
    window.render_guard()
    if window.pro:
        from .time_machine import track,add_point,ok_entry,TOKEN_KEYS
        scope=window.tm_scope(profile)
        path="/home/example/compose.yaml"
        track(window.store.root,profile.id,scope,path,pro=True)
        data=b"services: {}\n"
        token={k:1 for k in TOKEN_KEYS}
        token.update(size=len(data),mode=0o600)
        add_point(window.store.root,profile.id,scope,"Synthetic recovery point",[ok_entry(path,data,token,True)],pro=True)
    window.render_time_machine()
    if window.pro:
        from .recovery import analyze
        window.recovery_report=analyze(window.guard_report)
    window.render_recovery()
    if window.pro:
        window.migration_target=destination.id
        window.migration_paths="/home/example/compose.yaml"
        fixture={"home":"/home/example","hostname":"example-source","arch":"x86_64","docker":True,
                 "compose":True,"packages":"apt-get","free":2147483648,"projects":[],
                 "project_status":"checked","identity":"a"*64}
        window.migration_plan={"id":"b"*32,"target_id":destination.id,"source":fixture,
            "target":dict(fixture,hostname="example-destination",identity="c"*64),
            "total":16,"entries":[{"path":"/home/example/compose.yaml","kind":"file","token":{"size":16},"sha256":"d"*64}]}
    window.render_migration()
    if window.pro:
        from .assistant import diagnose, make_prompt
        window.assistant_report=diagnose(window.guard_report)
        window.assistant_scope=window.tm_scope(profile)
        window.assistant_cloud=True
        window.assistant_preview=("example:latest","e"*64,make_prompt(window.assistant_report,"General health"))
    window.render_assistant()

class Application(Adw.Application):
    def __init__(self,pro=False,smoke=False):
        super().__init__(application_id=APP_ID,flags=Gio.ApplicationFlags.NON_UNIQUE if smoke else Gio.ApplicationFlags.DEFAULT_FLAGS)
        self.pro=pro
        self.smoke=smoke
        self.smoke_status=1 if smoke else 0
        self.temp=None
    def do_activate(self):
        if self.get_active_window(): self.get_active_window().present(); return
        provider=Gtk.CssProvider(); provider.load_from_data(CSS.encode())
        Gtk.StyleContext.add_provider_for_display(Gdk.Display.get_default(),provider,Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
        if not self.smoke:
            Window(self,self.pro).present(); return
        self.temp=tempfile.TemporaryDirectory(prefix="serverharbor-ui-")
        window=Window(self,self.pro,store=Store(self.temp.name),smoke=True)
        window.stack.set_transition_type(Gtk.StackTransitionType.NONE)
        populate_smoke(window); window.present()
        window.set_sensitive(False)  # smoke fixtures are explicitly non-interactive
        pages=[("overview",window.overview,"24.5%"),
               ("assistant",window.assistant_page,"Review exactly what will be sent" if self.pro else "Server Assistant • Pro"),
               ("migration",window.migration_page,"3. Review migration plan" if self.pro else "Server Migration • Pro"),
               ("recovery",window.recovery_page,"Recovery priorities" if self.pro else "Intelligent Recovery • Pro"),
               ("guard",window.guard_page,"Critical · Failed service: example.service"),
               ("time_machine",window.time_machine_page,"Recovery points" if self.pro else "Time Machine • Pro"),
               ("services",window.services,"ssh.service"),
               ("containers",window.containers,"example-container"),
               ("command",window.command,"Remote command runner"),
               ("setup",window.setup_page,"Server setup"),
               ("terminal",window.terminal_page,"Interactive SSH terminal"),
               ("files",window.files_page,"Remote file manager"),
               ("compose",window.compose_page,"Docker Compose stacks"),
               ("updates",window.updates_page,"Server & container updates"),
               ("history",window.history,"Monitoring history" if self.pro else "ServerHarbor Pro")]
        def labels(widget):
            if isinstance(widget,Gtk.Label): yield widget.get_text()
            child=widget.get_first_child()
            while child is not None:
                yield from labels(child)
                child=child.get_next_sibling()
        def find_button(widget,title):
            if isinstance(widget,Gtk.Button) and widget.get_label()==title: return widget
            child=widget.get_first_child()
            while child is not None:
                found=find_button(child,title)
                if found is not None: return found
                child=child.get_next_sibling()
            return None
        state={"index":0,"deadline":time.monotonic()+6}
        def step():
            index=state["index"]
            if index>=len(pages):
                print("UI SMOKE TEST: 15/15 tabs mapped with nonzero content allocation and expected fixture labels",flush=True)
                try:
                    window.set_sensitive(True)
                    window.open_appearance()
                    if window.appearance_window is None:
                        raise RuntimeError("appearance window not created")
                    window.appearance_window.close()
                    print("PASS grouped navigation and appearance dialog creation",flush=True)
                except Exception as exc:
                    print(f"FAIL appearance: {exc}",file=sys.stderr,flush=True)
                    window.close(); self.quit(); return False
                if self.pro:
                    try:
                        from .dashboard_model import card, save_dashboard
                        d=dashboard_for(window.store.root,True)
                        d["cards"].append(card("note",title="Custom smoke card",note="Synthetic custom dashboard note"))
                        d["colors"]["background"]="#182030"
                        save_dashboard(window.store.root,True,d)
                        window.stack.set_visible_child_name("overview")
                        window.render_snapshot(window.snapshot)
                        if "Synthetic custom dashboard note" not in list(labels(window.overview)):
                            raise RuntimeError("custom card missing from overview")
                        window.set_sensitive(True)
                        window.customize_dashboard()
                        def verify_editor():
                            try:
                                editor=window.dashboard_editor
                                if not editor or not editor.get_mapped() or editor.preview.get_width()<=0:
                                    raise RuntimeError("dashboard editor not mapped")
                                if "Synthetic custom dashboard note" not in list(labels(editor.preview)):
                                    raise RuntimeError("custom preview card missing")
                                print("PASS Pro dashboard editor and custom card preview",flush=True)
                                self.smoke_status=0
                            except Exception as exc:
                                print(f"FAIL Pro dashboard editor: {exc}",file=sys.stderr,flush=True)
                            window.close(); self.quit(); return False
                        GLib.timeout_add(500,verify_editor)
                        return False
                    except Exception as exc:
                        print(f"FAIL Pro dashboard: {exc}",file=sys.stderr,flush=True)
                        window.close(); self.quit(); return False
                self.smoke_status=0
                window.close(); self.quit(); return False
            name,panel,expected=pages[index]
            try:
                child=window.stack.get_visible_child()
                if window.stack.get_parent() is None or window.stack.get_visible_child_name()!=name:
                    raise RuntimeError("tab stack missing from layout or wrong tab selected")
                mapped=window.stack.get_mapped() and child is not None and child.get_mapped() and panel.get_mapped()
                sized=mapped and min(child.get_width(),child.get_height(),panel.get_width(),panel.get_height())>0
                if not sized:
                    if time.monotonic()<state["deadline"]: return True
                    raise RuntimeError("tab content was not mapped with nonzero size")
                if not window.group_buttons[PAGE_GROUP[name]].get_active() or not window.nav_buttons[name].get_active():
                    raise RuntimeError("group navigation and selected page disagree")
                if any(row.get_visible()!=(group==PAGE_GROUP[name]) for group,row in window.group_rows.items()):
                    raise RuntimeError("navigation subgroups not isolated")
                if expected not in list(labels(panel)):
                    raise RuntimeError("expected fixture content is absent")
                if name=="assistant" and self.pro:
                    if "assistant_old_focus" not in state:
                        window.set_sensitive(True)
                        target=find_button(panel,"Clear session")
                        if target is None or not target.grab_focus(): raise RuntimeError("could not focus assistant action")
                        state["assistant_old_focus"]=target
                        window.render_assistant()
                        return True
                    old=state.pop("assistant_old_focus")
                    if window.get_focus() is old or old.get_parent() is not None and old.get_root() is window:
                        raise RuntimeError("focused assistant widget survived rebuild")
                    release_focus(panel); window.set_sensitive(False)
                    print("PASS focused assistant redraw",flush=True)
                if name=="migration":
                    content=list(labels(panel))
                    if self.pro and "Migration history" not in content: raise RuntimeError("Migration history missing")
                    if not self.pro and "3. Review migration plan" in content: raise RuntimeError("Free UI exposed Pro migration")
                if name=="recovery":
                    content=list(labels(panel))
                    if self.pro and "Recovery journal" not in content: raise RuntimeError("Pro recovery journal missing")
                    if not self.pro and "Recovery journal" in content: raise RuntimeError("Free UI exposed Pro recovery journal")
                if name=="guard":
                    content=list(labels(panel))
                    if self.pro and ("Change timeline" not in content or "Installed packages" not in content):
                        raise RuntimeError("Pro HarborGuard inventory or timeline missing")
                    if not self.pro and ("Change timeline" in content or "Installed packages" in content):
                        raise RuntimeError("Free UI exposed Pro inventory")
                if name=="time_machine":
                    content=list(labels(panel))
                    if self.pro and "/home/example/compose.yaml" not in content: raise RuntimeError("Time Machine sample missing")
                    if not self.pro and "Tracked configuration files" in content: raise RuntimeError("Free UI exposed Time Machine archive")
                print(f"PASS {name}: viewport {child.get_width()}x{child.get_height()}, content {panel.get_width()}x{panel.get_height()}, expected fixture visible",flush=True)
            except Exception as exc:
                print(f"FAIL {name}: {exc}",file=sys.stderr,flush=True)
                window.close(); self.quit(); return False
            state["index"]+=1
            state["deadline"]=time.monotonic()+6
            if state["index"]<len(pages): window.stack.set_visible_child_name(pages[state["index"]][0])
            return True
        window.stack.set_visible_child_name("overview")
        GLib.timeout_add(400,step)

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--pro-preview",action="store_true",help="Enable Pro only in an unconfigured development build (or synthetic smoke test).")
    parser.add_argument("--ui-smoke-test",action="store_true",help="Temporarily display synthetic fixtures and verify the fifteen tab allocations, without network or personal data.")
    parser.add_argument("--keyring-check",action="store_true",help="Read-only desktop password storage diagnostic; never prints passwords.")
    parser.add_argument("--version",action="version",version="ServerHarbor "+__version__)
    args=parser.parse_args()
    from .platform_support import allows_runtime
    if not allows_runtime(smoke=args.ui_smoke_test and not args.keyring_check):
        parser.error("This desktop platform is not ready for live connections. Use --ui-smoke-test for the offline compatibility preview.")
    if args.keyring_check:
        state,message=Keyring().probe(); print(f"{state}: {message}"); return 0 if state=="ready" else 1
    if args.pro_preview and not args.ui_smoke_test and not load_config()["allow_preview"]:
        parser.error("Pro preview is disabled in billing-configured builds.")
    app=Application(args.pro_preview,args.ui_smoke_test)
    try: status=app.run([sys.argv[0]])
    finally:
        if app.temp is not None: app.temp.cleanup()
    return app.smoke_status if args.ui_smoke_test else status

if __name__=="__main__": sys.exit(main())
