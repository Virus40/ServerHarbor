"""GTK panels for terminal, files, Compose and maintenance."""
import os
import signal
import posixpath
from pathlib import Path
from gi.repository import Gtk, Gio, GLib
from .core import HarborError, run_remote, admin_command, AuthenticationError, sudo_needs_password
from .management import *
from .widgets import box, label, button, clear, scroll
try:
    import gi
    gi.require_version("Vte","3.91")
    from gi.repository import Vte
except (ImportError,ValueError):
    Vte=None

class ManagementMixin:
    def management_guard(self,pro=False,connected=True):
        if pro and not self.pro:
            self.alert("Pro feature","Unlock Pro from the Upgrade button."); return False
        if self.smoke or self.busy or self.auth_prompt or not self.selected: return False
        if not self.profile_allowed(self.selected): self.alert("Pro required","This profile is outside the two Free slots."); return False
        if not self.store.trusted(self.selected) or (connected and not self.connected):
            self.alert("Connect first","Verify the server's SSH host key and connect before using this tool."); return False
        return True

    def reset_management(self):
        self.stop_terminal()
        self.term_session=None
        self.file_path="~"
        self.build_terminal()
        self.build_files()
        self.build_compose()
        self.build_updates()

    def console(self,panel,height=180,editable=False):
        view=Gtk.TextView(editable=editable,monospace=True,wrap_mode=Gtk.WrapMode.WORD_CHAR)
        area=scroll(view); area.set_size_request(-1,height); panel.append(area)
        return view

    def result_text(self,result):
        rc,out,err=result
        return f"Exit status: {rc}\n\n"+(out+"\n"+err)[-200000:]

    def management_done(self,body=None):
        self.status.set_text("Connected" if self.connected else "Ready")
        if body: self.bottom.set_text(body)

    def run_management(self,fn,done,error,admin=False,pro=False):
        if not self.management_guard(pro): return
        p=self.selected; login=self.passwords.get(p.id)
        def start():
            if self.selected!=p or not self.management_guard(pro): return
            sudo=self.sudo_passwords.get(p.id) if admin else None
            def runner(cmd,data=None,timeout=30,elevated=False):
                return run_remote(p,self.store,cmd,timeout=timeout,password=login,
                                  sudo_password=sudo if elevated else None,input_bytes=data)
            def completed(value):
                self.management_done()
                done(value)
            self.work(lambda:fn(runner,sudo is not None),completed,on_error=error)
        if admin and p.id not in self.sudo_passwords:
            self.request_admin_password(p,start,allow_passwordless=True)
        else: start()

    def build_terminal(self):
        clear(self.terminal_page)
        self.terminal_page.append(label("Interactive SSH terminal","heading"))
        self.terminal_page.append(label("Open a real SSH shell. Sign in in the terminal if asked; saved app passwords are not typed automatically. Changing servers closes the shell.","muted",True))
        self.term_status=label("Shell closed","muted",True); self.terminal_page.append(self.term_status)
        row=box(False,8); row.append(button("Open shell",self.open_terminal,"suggested-action")); row.append(button("Close shell",self.stop_terminal)); self.terminal_page.append(row)
        self.term=None
        if Vte is None:
            self.terminal_page.append(label("VTE 3.91 is unavailable in this runtime. Rebuild with the bundled VTE module, or install native GTK4 VTE.","warning",True)); return
        self.term=Vte.Terminal()
        self.term.set_scrollback_lines(3000); self.term.set_hexpand(True); self.term.set_vexpand(True)
        self.term.set_size_request(-1,280)
        terminal_row=box(False,0); terminal_row.set_vexpand(True); terminal_row.append(self.term)
        terminal_row.append(Gtk.Scrollbar(orientation=Gtk.Orientation.VERTICAL,adjustment=self.term.get_vadjustment()))
        self.terminal_page.append(terminal_row)
        tools=box(False,8)
        tools.append(button("Copy selection",lambda:self.term.copy_clipboard_format(Vte.Format.TEXT) if self.term else None))
        tools.append(button("Paste",lambda:self.term.paste_clipboard() if self.term else None))
        self.terminal_page.append(tools)

    def open_terminal(self):
        if not self.management_guard(connected=False) or self.term is None: return
        if getattr(self,"term_session",None): return
        term=self.term; p=self.selected
        term.reset(True,True)
        term.set_input_enabled(True)
        session={"pid":None,"cancel":Gio.Cancellable(),"term":term,"stopped":False}
        self.term_session=session
        self.term_status.set_text("Opening SSH shell…")
        def exited(_term,status):
            session["pid"]=None
            try: term.disconnect(handler)
            except (TypeError,RuntimeError): pass
            if getattr(self,"term_session",None) is session:
                self.term_session=None
                self.term_status.set_text("Shell exited")
        handler=term.connect("child-exited",exited)
        session["handler"]=handler
        def spawned(_term,pid,error,_data=None):
            if error:
                if getattr(self,"term_session",None) is session:
                    self.term_session=None
                    self.term_status.set_text("Shell failed: "+str(error))
                try: term.disconnect(handler)
                except (TypeError,RuntimeError): pass
                return
            session["pid"]=pid
            if session["stopped"] and pid>0:
                try: os.kill(pid,signal.SIGTERM)
                except ProcessLookupError: pass
            elif getattr(self,"term_session",None) is session:
                self.term_status.set_text("SSH shell open • "+p.destination)
                term.grab_focus()
        try:
            import shutil
            argv=terminal_args(p,self.store.known_hosts(p))
            argv[0]=shutil.which("ssh") or "ssh"
            term.spawn_async(Vte.PtyFlags.DEFAULT,None,argv,None,GLib.SpawnFlags.SEARCH_PATH,None,10000,session["cancel"],spawned,None)
        except Exception as e:
            self.term_session=None; term.disconnect(handler); self.term_status.set_text("Shell failed: "+str(e))

    def stop_terminal(self):
        s=getattr(self,"term_session",None)
        if not s: return
        s["stopped"]=True
        s["cancel"].cancel()
        if s["pid"] and s["pid"]>0:
            try: os.kill(s["pid"],signal.SIGTERM)
            except ProcessLookupError: pass
        s["term"].set_input_enabled(False)
        # Keep the session until child-exited, unless rebuilding for another server.
        if hasattr(self,"term_status"): self.term_status.set_text("Closing shell…")

    def build_files(self):
        clear(self.files_page)
        self.files_page.append(label("Remote file manager","heading"))
        self.files_page.append(label("Browse with your SSH user's permissions. Upload and download regular files up to 4 MiB; uploads never overwrite. Remote Python 3 required.","muted",True))
        row=box(False,6); self.path_entry=Gtk.Entry(text=self.file_path); self.path_entry.set_hexpand(True)
        self.path_entry.connect("activate",lambda *_:self.browse_files(self.path_entry.get_text()))
        row.append(self.path_entry); row.append(button("Open",lambda:self.browse_files(self.path_entry.get_text()),"suggested-action")); self.files_page.append(row)
        row=box(False,6); row.append(button("Home",lambda:self.browse_files("~"))); row.append(button("Up",lambda:self.browse_files(posixpath.dirname(self.file_path) or "/"))); row.append(button("New folder",self.new_folder)); row.append(button("Upload",self.upload_file)); self.files_page.append(row)
        self.file_status=label("Open a directory to list files.","muted",True); self.files_page.append(self.file_status)
        self.file_rows=box(spacing=5); self.files_page.append(self.file_rows)

    def browse_files(self,path):
        if not self.management_guard(): return
        try: cmd=file_command("list",path)
        except HarborError as e: self.alert("Invalid path",e); return
        self.loaded_pages.add("files")
        self.file_status.set_text("Loading directory…")
        def done(result):
            try: self.file_path,rows=parse_files(result)
            except HarborError as e: self.file_status.set_text(str(e)); self.management_done(); return
            self.path_entry.set_text(self.file_path)
            self.file_status.set_text(f"{len(rows)} entries • {self.file_path}")
            clear(self.file_rows)
            for r in rows:
                name=r["name"]; row=box(False,8,css="record")
                text=label(name.encode("utf-8","replace").decode("utf-8"),"section",True); text.set_hexpand(True); row.append(text)
                row.append(label(r["kind"]+ (f" • {r['size']:,} B" if r["kind"]=="file" else ""),"muted"))
                try: target=child_path(self.file_path,name)
                except HarborError: target=None
                if target and r["kind"]=="directory": row.append(button("Open",lambda p=target:self.browse_files(p)))
                if target and r["kind"]=="file" and r["size"]<=TRANSFER_LIMIT: row.append(button("Download",lambda p=target:self.download_file(p)))
                if self.pro and target and r["kind"]=="file":
                    from .time_machine import tracked_path,FILE_LIMIT
                    try: supported=tracked_path(target) if r["size"]<=FILE_LIMIT else None
                    except HarborError: supported=None
                    if supported: row.append(button("Track",lambda p=target:self.tm_track(p,from_files=True)))
                self.file_rows.append(row)
            self.management_done("Directory loaded.")
        self.fetch(cmd,done,on_error=lambda e:self.file_status.set_text(e))

    def new_folder(self):
        if not self.management_guard() or self.file_path=="~": return
        from gi.repository import Adw
        p=self.selected; directory=self.file_path
        d=Adw.MessageDialog(transient_for=self,modal=True,heading="Create remote folder",body=directory)
        field=Gtk.Entry(placeholder_text="Folder name"); d.set_extra_child(field)
        d.add_response("cancel","Cancel"); d.add_response("create","Create")
        def response(_d,r):
            if r!="create" or self.selected!=p: return
            try: cmd=file_command("mkdir",child_path(directory,field.get_text()))
            except HarborError as e: self.alert("Invalid folder",e); return
            def done(result):
                if result[0]: self.alert("Folder creation failed",self.result_text(result))
                else: self.browse_files(directory)
            self.fetch(cmd,done)
        d.connect("response",response); d.present()

    def choose_file(self,title,action,callback,name=None):
        d=Gtk.FileChooserNative(title=title,transient_for=self,action=action,accept_label="Select",cancel_label="Cancel")
        if name: d.set_current_name(name)
        def response(dialog,r):
            try:
                if r==Gtk.ResponseType.ACCEPT:
                    f=dialog.get_file(); path=f.get_path() if f else None
                    if not path: raise HarborError("Choose a local file.")
                    callback(path)
            except (OSError,HarborError) as e: self.alert("File operation failed",e)
            finally: dialog.destroy()
        d.connect("response",response); d.show()

    def upload_file(self):
        if not self.management_guard() or self.file_path=="~": return
        p=self.selected; directory=self.file_path
        def chosen(path):
            if self.selected!=p or not self.management_guard(): return
            data=read_local(path); target=child_path(directory,Path(path).name); cmd=file_command("upload",target)
            def approved():
                if self.selected!=p: return
                def done(result):
                    if result[0]: self.alert("Upload failed",self.result_text(result))
                    else: self.browse_files(directory)
                self.run_management(lambda run,_:run(cmd,data,60,False),done,lambda e:self.file_status.set_text(e))
            self.confirm("Upload file?",f"{p.name}: {target}\n{len(data):,} bytes. Existing files will not be replaced.",approved,"Upload")
        self.choose_file("Select file to upload",Gtk.FileChooserAction.OPEN,chosen)

    def download_file(self,path):
        if not self.management_guard(): return
        p=self.selected
        def chosen(local):
            if self.selected!=p or not self.management_guard(): return
            def done(data):
                try:
                    # Never silently replace a local file, even if the chooser offered replacement.
                    with open(local,"xb") as f: f.write(data)
                    self.management_done(f"Downloaded {len(data):,} bytes.")
                except FileExistsError:
                    def replace():
                        try:
                            with open(local,"wb") as f: f.write(data)
                            self.management_done(f"Downloaded {len(data):,} bytes.")
                        except OSError as e: self.alert("Could not save file",e)
                    self.confirm("Replace local file?",f"The selected destination already exists: {local}. Replace its contents?",replace,"Replace",True)
                except OSError as e: self.alert("Could not save file",e)
            self.run_management(lambda run,_:decode_download(run(file_command("download",path),None,60,False)),done,lambda e:self.file_status.set_text(e))
        self.choose_file("Save downloaded file",Gtk.FileChooserAction.SAVE,chosen,posixpath.basename(path))

    def build_compose(self):
        clear(self.compose_page); self.compose_page.append(label("Docker Compose stacks","heading"))
        if not self.pro:
            self.compose_page.append(label("Pro • Edit Compose YAML, validate configuration and deploy named stacks.","muted",True)); return
        self.compose_page.append(label("Deploy with Compose v2 to a unique staged YAML path under your server home. Project names are prefixed serverharbor-. Existing matching projects may be recreated. Use absolute bind-mount paths; relative files resolve inside the staging directory. Save editor changes before switching servers.","muted",True))
        self.compose_name=Gtk.Entry(placeholder_text="Project name, e.g. web"); self.compose_page.append(self.compose_name)
        self.compose_editor=self.console(self.compose_page,250,True); self.compose_editor.get_buffer().set_text(COMPOSE_EXAMPLE)
        row=box(False,6); row.append(button("Load local YAML",self.compose_load)); row.append(button("Save local YAML",self.compose_save)); self.compose_page.append(row)
        self.compose_admin=Gtk.CheckButton(label="Use authorized sudo for Docker"); self.compose_page.append(self.compose_admin)
        self.compose_page.append(button("Validate & deploy",self.compose_deploy,"suggested-action"))
        self.compose_result=self.console(self.compose_page,140)

    def compose_load(self):
        if not self.pro or self.busy: return
        p=self.selected
        def chosen(path):
            if self.selected!=p: return
            with open(path,"rb") as f: data=f.read(COMPOSE_LIMIT+1)
            if len(data)>COMPOSE_LIMIT: raise HarborError("YAML exceeds 256 KiB.")
            try: text=data.decode("utf-8")
            except UnicodeError as e: raise HarborError("Choose a UTF-8 YAML file.") from e
            self.confirm("Replace editor contents?","Unsaved editor changes will be replaced.",lambda:self.compose_editor.get_buffer().set_text(text),"Load")
        self.choose_file("Load Compose YAML",Gtk.FileChooserAction.OPEN,chosen)

    def compose_save(self):
        if not self.pro or self.busy: return
        buf=self.compose_editor.get_buffer(); data=buf.get_text(*buf.get_bounds(),True).encode("utf-8")
        if len(data)>COMPOSE_LIMIT: return self.alert("YAML too large","Maximum 256 KiB.")
        def chosen(path):
            def write(mode):
                try:
                    with open(path,mode) as f: f.write(data)
                    self.bottom.set_text("Saved local YAML.")
                except OSError as e: self.alert("Could not save YAML",e)
            if os.path.exists(path): self.confirm("Replace local YAML?",path,lambda:write("wb"),"Replace",True)
            else: write("xb")
        self.choose_file("Save Compose YAML",Gtk.FileChooserAction.SAVE,chosen,"compose.yaml")

    def compose_deploy(self):
        if not self.management_guard(pro=True): return
        p=self.selected; name=self.compose_name.get_text().strip()
        buf=self.compose_editor.get_buffer(); yaml=buf.get_text(*buf.get_bounds(),True)
        admin=self.compose_admin.get_active()
        try: compose_stage(name,yaml)
        except HarborError as e: self.alert("Invalid stack",e); return
        def approved():
            if self.selected!=p: return
            self.run_management(lambda run,pw:deploy_compose(self.pro,name,yaml,run,admin,pw),
                lambda result:self.maintenance_result(self.compose_result,result,"Compose deployment"),lambda e:self.compose_result.get_buffer().set_text(e),admin,True)
        self.confirm("Deploy "+project_name(name)+"?",f"Server: {p.name}. Your YAML will be staged, then Docker Compose validates it before running up -d. This may pull images, expose ports, run privileged containers, create or recreate containers and modify data. Review every volume and permission. No automatic rollback or removal.",approved,"Validate & deploy",True)

    def build_updates(self):
        clear(self.updates_page); self.updates_page.append(label("Server & container updates","heading"))
        self.updates_page.append(label("Available package updates • APT, Pacman and DNF. Checks use existing repository metadata; results may be stale. No packages are installed.","muted",True))
        self.updates_page.append(button("Check available packages",self.scan_packages,"suggested-action"))
        self.package_rows=box(spacing=5); self.updates_page.append(self.package_rows)
        self.package_checks=[]; self.package_manager=None
        if self.pro:
            row=box(False,6); self.package_refresh=button("Refresh APT metadata",self.refresh_packages); self.package_preview=button("Preview selected upgrades",self.preview_packages); row.append(self.package_refresh); row.append(self.package_preview); self.updates_page.append(row)
            self.updates_page.append(label("Managed refresh and installation are APT-only; other managers are read-only.", "muted",True))
        else: self.updates_page.append(label("Pro unlocks refreshing APT metadata, previewing and applying selected package upgrades.","muted",True))
        self.updates_page.append(Gtk.Separator())
        self.updates_page.append(label("Container image updates","section"))
        if self.pro:
            self.updates_page.append(label("Compare local repository digests with current registry manifests using Docker Buildx or the Docker manifest CLI. Checks do not pull images, restart containers or guarantee an update; differing index/platform digests need review. Up to 30 containers per scan.","muted",True))
            self.update_admin=Gtk.CheckButton(label="Use authorized sudo for Docker"); self.updates_page.append(self.update_admin)
            self.updates_page.append(button("Check image digests",self.scan_images))
            self.image_rows=box(spacing=5); self.updates_page.append(self.image_rows)
        else: self.updates_page.append(label("Pro • Registry digest comparison and potential image update detection.","muted",True))
        self.update_result=self.console(self.updates_page,150)

    def maintenance_result(self,view,result,title):
        view.get_buffer().set_text(self.result_text(result))
        self.management_done(title+(" completed." if result[0]==0 else " failed; see output."))
        if result[0] and self.selected and sudo_needs_password(result): self.sudo_passwords.pop(self.selected.id,None)
        self.loaded_pages.discard("containers"); self.loaded_pages.discard("services")

    def scan_packages(self):
        if not self.management_guard(): return
        clear(self.package_rows); self.package_checks=[]; self.package_manager=None
        self.update_result.get_buffer().set_text("Identifying package manager and checking cached metadata…")
        def done(value):
            manager,rows=value
            self.package_manager=manager
            clear(self.package_rows)
            self.package_rows.append(label(f"{len(rows)} available updates • {PACKAGE_LABELS[manager]} • cached metadata","section"))
            for name,version,arch,current in rows[:300]:
                title=f"{name}"+(f" ({arch})" if arch else "")+f" • {current} → {version}"
                if self.pro and manager=="apt":
                    chk=Gtk.CheckButton(label=title); self.package_rows.append(chk); self.package_checks.append((name if ":" in name or arch=="all" else name+":"+arch,chk))
                else: self.package_rows.append(label(title,wrap=True))
            if len(rows)>300: self.package_rows.append(label("Showing first 300 packages.","muted"))
            if manager!="apt": self.package_rows.append(label("Read-only check. Use your distribution's supported upgrade procedure.", "muted",True))
            self.update_result.get_buffer().set_text("Cached query completed. Metadata freshness has not been verified.")
            self.management_done()
        self.run_management(lambda run,pw:scan_cached_package_updates(run),done,lambda e:self.update_result.get_buffer().set_text(e))

    def refresh_packages(self):
        if not self.management_guard(pro=True): return
        if self.package_manager not in (None,"apt"): return self.alert("APT only","This package manager is supported for read-only checks only.")
        p=self.selected
        def approved():
            if self.selected!=p: return
            def operation(run,pw):
                require_apt_manager(run)
                return run(admin_command(PACKAGE_REFRESH,pw),None,180,True)
            self.run_management(operation,
                lambda r:self.maintenance_result(self.update_result,r,"APT metadata refresh"),
                lambda e:self.update_result.get_buffer().set_text(e),True,True)
        self.confirm("Refresh server package lists?",f"{p.name}: apt-get update contacts configured repositories and refreshes package metadata. It does not install upgrades.",approved,"Refresh")

    def preview_packages(self):
        if not self.management_guard(pro=True): return
        if self.package_manager!="apt": return self.alert("APT scan required","Check available packages on an APT server before selecting upgrades.")
        p=self.selected; names=[n for n,c in self.package_checks if c.get_active()]
        try: cmd=package_command(names,True)
        except HarborError as e: self.alert("Select packages",e); return
        def done(result):
            self.maintenance_result(self.update_result,result,"Upgrade simulation")
            if result[0]: return
            def apply():
                if self.selected!=p: return
                def operation(run,pw):
                    require_apt_manager(run)
                    return deploy_packages(self.pro,names,run,pw)
                self.run_management(operation,
                    lambda r:self.maintenance_result(self.update_result,r,"Package upgrade"),
                    lambda e:self.update_result.get_buffer().set_text(e),True,True)
            # Bounded output also remains in the Updates result pane.
            self.confirm("Apply selected package upgrades?",f"{p.name}: {', '.join(names)}\n\nSimulation output:\n{result[1][-7000:]}\n\nDependencies may also change and services may restart. Package removals are blocked; no automatic reboot. The simulation will be repeated before installation.",apply,"Install upgrades",True)
        def operation(run,pw):
            require_apt_manager(run)
            return run(cmd,None,60,False)
        self.run_management(operation,done,lambda e:self.update_result.get_buffer().set_text(e),pro=True)

    def scan_images(self):
        if not self.management_guard(pro=True): return
        admin=self.update_admin.get_active()
        self.update_result.get_buffer().set_text("Querying registry manifests…")
        def progress(i,n,name):
            def update():
                if not self.closed: self.bottom.set_text(f"Checking image {i}/{n}: {name}")
                return False
            GLib.idle_add(update)
        def done(value):
            rows,total=value; clear(self.image_rows)
            self.image_rows.append(label(f"Checked {len(rows)} of {total} containers","section"))
            for name,ref,status in rows:
                card=box(css="card",spacing=3); card.append(label(name,"section")); card.append(label(ref,"muted",True)); card.append(label(status,wrap=True)); self.image_rows.append(card)
            self.update_result.get_buffer().set_text("Registry scan complete. No images were pulled or containers restarted.")
            self.management_done()
        self.run_management(lambda run,pw:check_container_updates(self.pro,run,admin,pw,progress),done,lambda e:self.update_result.get_buffer().set_text(e),admin,True)
