"""Small Pro dialog; payment I/O is independent of SSH jobs."""
import concurrent.futures, time
from gi.repository import Adw, Gio, GLib, Gtk, Gdk
from .polar_billing import Billing, PLANS, RECHECK_SECONDS
from .core import HarborError
from .widgets import box, label, button, clear

class BillingMixin:
    def init_billing(self,preview):
        self.billing=Billing(self.store.root)
        self._preview=bool(preview and (self.smoke or self.billing.config["allow_preview"]))
        self.billing_pool=concurrent.futures.ThreadPoolExecutor(max_workers=1)
        self.billing_busy=False
        self.billing_dialog=None
        self.billing_note=""
        self.billing_next=0
        self.edition_shown=self.pro
    @property
    def pro(self): return self._preview or self.billing.active()
    def edition_tick(self):
        if self.closed: return False
        self.sync_edition()
        if not self.smoke and not self._preview and self.billing.config["enabled"] and self.billing.code and not self.billing_busy and time.monotonic()>=self.billing_next:
            self.billing_job(self.billing.refresh,quiet=True)
        return True
    def sync_edition(self):
        active=self.pro
        if not active:
            self.close_dashboard_editor()
            self.close_time_machine_dialog()
        # Don't tear down a currently running job's widgets or its output.
        # Entry points still check the live entitlement, even during a job.
        if self.edition_shown!=active and not self.busy and not self.auth_prompt:
            self.edition_shown=active
            if not active:
                self.guard_auto=False
                self.tm_drift={}
                self.recovery_report=None
                self.migration_plan=None
                self.migration_inspection=None
                self.reset_assistant()
                self.guard_report={k:v for k,v in self.guard_report.items() if k in ("metrics","services","docker")}
            self.title_widget.set_subtitle("Pro preview" if self._preview else "Server management • "+("Pro" if active else "Free"))
            self.nav_buttons["history"].set_label("History" if active else "Pro")
            if self.selected and not self.profile_allowed(self.selected):
                self.select_server(self.servers_list,self.servers_list.get_selected_row(),False)
            else:
                self.build_compose(); self.build_updates()
                self.render_history()
                self.render_guard()
                self.render_time_machine()
                self.render_recovery()
                self.render_migration()
                self.render_assistant()
                if self.snapshot: self.render_snapshot(self.snapshot)
                else: self.render_empty()
            self.update_controls()
            self.render_billing_dialog()
        if hasattr(self,"upgrade_btn"): self.upgrade_btn.set_label("Pro" if active else "Upgrade")
    def billing_job(self,fn,on_success=None,quiet=False):
        if self.billing_busy or self.closed or self.smoke: return
        self.billing_busy=True
        self.billing_next=time.monotonic()+RECHECK_SECONDS
        self.billing_note="Contacting billing service…"
        self.render_billing_dialog()
        future=self.billing_pool.submit(fn)
        def finish():
            if self.closed: return False
            self.billing_busy=False
            try:
                value=future.result()
                self.billing_note=""
                if on_success: on_success(value)
                elif not quiet: self.billing_note="License verified." if self.billing.active() else "No active license. Check your Polar purchase."
            except (HarborError,OSError) as e:
                self.billing_note=str(e)
            except Exception:
                self.billing_note="Billing service unavailable. Try again later."
            self.sync_edition()
            self.render_billing_dialog()
            return False
        future.add_done_callback(lambda _:GLib.idle_add(finish))
    def open_billing(self):
        if self.billing_dialog is not None:
            self.billing_dialog.present(); return
        d=Adw.MessageDialog(transient_for=self,modal=True,heading="ServerHarbor Pro")
        d.add_response("close","Close"); d.set_close_response("close")
        self.billing_content=box(spacing=10)
        d.set_extra_child(self.billing_content)
        d.connect("response",lambda *_:setattr(self,"billing_dialog",None))
        self.billing_dialog=d
        self.render_billing_dialog()
        d.present()
    def render_billing_dialog(self):
        if self.billing_dialog is None: return
        panel=self.billing_content; clear(panel)
        if self._preview:
            panel.append(label("Development preview — Pro enabled","section"))
            panel.append(label("No real purchase is possible in preview mode.","muted",True)); return
        if self.pro:
            panel.append(label("Pro active","section",True))
            panel.append(label("Your Polar license is verified. Lifetime purchases do not renew; subscriptions stay active while Polar grants access.", "muted",True))
        else:
            panel.append(label("Unlimited servers, dashboard customization, Compose, package and container update tools, monitoring history, HarborGuard change intelligence, Time Machine recovery points, Intelligent Recovery, Server Migration, and Server Assistant.", "muted",True))
            if self.billing.status=="revoked": panel.append(label("License no longer active. Your server profiles and dashboards are preserved.","warning",True))
            elif self.billing.status=="unchecked": panel.append(label("Verifying saved license…","muted",True))
            elif self.billing.status=="unavailable": panel.append(label("Polar could not verify the license. Retry when online.","warning",True))
        enabled=bool(self.billing.config["enabled"] and not self.billing_busy)
        if self.billing.config["mode"]=="sandbox":
            panel.append(label("Polar sandbox • test purchases only.","warning",True))
        if not self.billing.config["enabled"]:
            panel.append(label("Checkout is not configured in this development build.","warning",True))
        if not self.pro:
            for plan,(_,price) in PLANS.items():
                text=price+(" • save $11.89" if plan=="annual" else "")
                b=button(text,lambda p=plan:self.start_checkout(p),"suggested-action" if plan=="annual" else None)
                b.set_sensitive(enabled and (not self.billing.code or self.billing.status=="revoked")); panel.append(b)
            panel.append(label("Monthly and annual renew automatically unless canceled. Lifetime is a one-time purchase. USD; applicable tax may be added at checkout.","muted",True))
            panel.append(label("After checkout, copy your license key from Polar's customer portal and activate it here.","muted",True))
            activate=button("Activate / restore license",self.restore_purchase,"suggested-action"); activate.set_sensitive(enabled); panel.append(activate)
        row=box(False,6)
        check=button("Verify license",lambda:self.billing_job(self.billing.refresh)); check.set_sensitive(enabled and bool(self.billing.code)); row.append(check)
        manage=button("Manage billing",lambda:self.billing_job(self.billing.portal,self.open_portal_url)); manage.set_sensitive(enabled); row.append(manage)
        panel.append(row)
        if self.billing.code:
            unlink=button("Unlink local license",self.unlink_license); unlink.set_sensitive(enabled); panel.append(unlink)
        panel.append(label("Verification requires internet at startup and periodically while Pro is in use. Server connections and Free features remain local.","muted",True))
        if self.billing_note: panel.append(label(self.billing_note,"warning" if not self.billing_busy else "muted",True))
    def start_checkout(self,plan):
        if self.pro or self.billing_busy or not self.billing.config["enabled"]: return
        price=PLANS[plan][1]
        renewal="This renews automatically unless canceled." if plan!="lifetime" else "A one-time payment with no renewal."
        self.confirm("Open secure checkout?",price+" USD. "+renewal+" Your browser opens Polar. After purchase, activate your license key. If you already purchased, restore instead.",
                     lambda:self.billing_job(lambda:self.billing.begin(plan),self.open_checkout_url),"Open checkout")
    def open_checkout_url(self,url):
        try:
            Gio.AppInfo.launch_default_for_uri(url,None)
            self.billing_note="After purchase, open Polar's customer portal and paste your license using Activate / restore license."
        except GLib.Error: self.billing_note="Could not open your browser."
    def open_portal_url(self,url):
        try:
            Gio.AppInfo.launch_default_for_uri(url,None)
            self.billing_note="Sign in with the email used for your Polar purchase."
        except GLib.Error: self.billing_note="Could not open your browser."
    def restore_purchase(self):
        if self.pro or self.billing_busy: return
        d=Adw.MessageDialog(transient_for=self,modal=True,heading="Activate ServerHarbor Pro",
                           body="Copy the complete customer license key from your Polar customer portal, including any spaces in its prefix. Do not use an organization API token.")
        field=Gtk.PasswordEntry(placeholder_text="License key",show_peek_icon=True); d.set_extra_child(field)
        d.add_response("cancel","Cancel"); d.add_response("restore","Activate")
        d.set_close_response("cancel")
        def response(_d,r):
            code=field.get_text().strip(); field.set_text("")
            if r=="restore":
                def activated(_result):
                    self.billing_note="Pro activated." if self.billing.active() else "License is not active."
                self.billing_job(lambda:self.billing.restore(code),activated)
        d.connect("response",response); d.present()
    def unlink_license(self):
        self.confirm("Unlink this license?","This removes the saved key from this computer only. It does not cancel billing, delete your dashboards or revoke the purchase.",
                     lambda:self.billing_job(self.billing.forget),"Unlink")
