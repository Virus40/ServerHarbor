"""GTK Time Machine panel and explicit one-file recovery review."""
import datetime
from gi.repository import Gtk,Adw
from .core import HarborError
from .time_machine import (TRACK_LIMIT,POINT_LIMIT,ERRORS,scope_for,load_archive,track,
    add_point,delete_point,tracked_path,point_label,capture_command,parse_capture,compare,
    prior_entry,entry_bytes,get_entry,perform_restore,check_drift)
from .widgets import box,label,button,clear

class TimeMachineMixin:
    def tm_scope(self,p):
        if self.smoke: return scope_for(p.destination,b"synthetic-only")
        try: return scope_for(p.destination,self.store.known_hosts(p).read_bytes())
        except OSError as exc: raise HarborError("Verify the host key before accessing this archive.") from exc

    def tm_access(self,connected=False,quiet=False):
        p=self.selected
        if self.closed or self.smoke or not self.pro or not self.profile_allowed(p) or self.busy or self.auth_prompt:
            return False
        if not self.store.trusted(p) or (connected and not self.connected):
            if not quiet: self.alert("Connect first","Verify the host key and connect before using this tool.")
            return False
        return True

    def close_time_machine_dialog(self):
        d=getattr(self,"tm_dialog",None)
        if d is not None:
            self.tm_dialog=None
            d.close()

    def reset_time_machine(self):
        self.close_time_machine_dialog()
        self.tm_note=""
        self.tm_drift={}
        self.render_time_machine()

    def render_time_machine(self):
        panel=self.time_machine_page
        clear(panel)
        panel.append(label("Server Time Machine","heading"))
        if not self.pro:
            hero=box(css="card",spacing=8)
            hero.append(label("Time Machine • Pro","section"))
            hero.append(label("Track selected configuration files, capture recovery points, compare changes and review supported restores.","muted",True))
            hero.append(button("View Pro",self.open_billing,"suggested-action")); panel.append(hero)
            return
        p=self.selected
        if not self.profile_allowed(p):
            panel.append(label("Select a server to review recovery points.","muted",True)); return
        if not self.smoke and not self.store.trusted(p):
            panel.append(label("Verify this server's SSH host key to start configuration history.","muted",True))
            panel.append(button("Connect",self.refresh,"suggested-action")); return
        try: doc=load_archive(self.store.root,p.id,self.tm_scope(p))
        except (HarborError,OSError) as exc:
            panel.append(label(str(exc),"warning",True)); return
        panel.append(label("Configuration history, stored locally. Only files you explicitly track are captured.","muted",True))
        if not self.connected: panel.append(label("Offline • saved recovery points are available; connect to capture or compare live.","muted",True))
        if getattr(self,"tm_note",""): panel.append(label(self.tm_note,"muted",True))
        tracking=box(css="card",spacing=8)
        tracking.append(label("Tracked configuration files","section"))
        tracking.append(label(f"{len(doc['tracked'])}/{TRACK_LIMIT} files • UTF-8 configuration files up to 128 KiB each","muted",True))
        row=box(False,6)
        entry=Gtk.Entry(placeholder_text="/home/admin/compose.yaml"); entry.set_hexpand(True)
        row.append(entry); row.append(button("Track file",lambda:self.tm_track(entry.get_text()),"suggested-action"))
        entry.connect("activate",lambda *_:self.tm_track(entry.get_text()))
        tracking.append(row)
        tracking.append(button("Browse remote files",lambda:self.stack.set_visible_child_name("files")))
        for path in doc["tracked"]:
            row=box(False,8); text=label(path,wrap=True,selectable=True); text.set_hexpand(True)
            row.append(text); row.append(button("Untrack",lambda v=path:self.tm_untrack(v))); tracking.append(row)
            if path in getattr(self,"tm_drift",{}):
                state=self.tm_drift[path]
                tracking.append(label(state,"good" if state=="Matches latest saved contents" else "warning",True))
        if not doc["tracked"]: tracking.append(label("Add a path or use Track in the Files tab.","muted",True))
        check=button("Check for changes",self.tm_check_changes)
        check.set_sensitive(bool(self.connected and doc["tracked"]))
        tracking.append(check)
        capture=button("Create recovery point",self.tm_capture_dialog,"suggested-action")
        capture.set_sensitive(bool(self.connected and doc["tracked"] and len(doc["points"])<POINT_LIMIT))
        tracking.append(capture)
        tracking.append(label("Recovery points may contain secrets in configuration text. They are not encrypted and never uploaded by ServerHarbor.","muted",True))
        panel.append(tracking)
        panel.append(label("Recovery points","section"))
        panel.append(label(f"{len(doc['points'])}/{POINT_LIMIT} saved • no automatic deletion • single-file restore only","muted",True))
        if len(doc["points"])>=POINT_LIMIT: panel.append(label("Archive full. Delete a point deliberately before capturing or restoring.","warning",True))
        for index,point in enumerate(reversed(doc["points"])):
            captured=sum(e["status"]=="ok" for e in point["files"])
            try: stamp=datetime.datetime.fromtimestamp(point["time"]).strftime("%Y-%m-%d %H:%M")
            except (OverflowError,OSError,ValueError): stamp="Unknown time"
            exp=Gtk.Expander(label=point["label"]+"  •  "+stamp,expanded=index==0)
            card=box(css="card",spacing=6)
            if point["kind"]=="before_restore": card.append(label("Pre-restore rollback point","section"))
            card.append(label(f"{captured}/{len(point['files'])} files captured"+(" • partial" if captured!=len(point["files"]) else ""),
                              "good" if captured==len(point["files"]) else "warning",True))
            for e in point["files"]:
                card.append(label(e["path"],"section",True,selectable=True))
                if e["status"]!="ok":
                    card.append(label(ERRORS[e["code"]],"warning",True)); continue
                prior=prior_entry(doc,point["id"],e["path"])
                changed="First saved version" if prior is None else ("Unchanged" if prior[1]["sha256"]==e["sha256"] else "Changed since prior recovery point")
                card.append(label(f"{e['token']['size']:,} bytes • {changed} • SHA-256 {e['sha256'][:12]}…","muted",True))
                actions=box(False,6)
                actions.append(button("View",lambda pid=point["id"],path=e["path"]:self.tm_view(pid,path)))
                old_btn=button("Compare prior",lambda pid=point["id"],path=e["path"]:self.tm_compare_prior(pid,path))
                old_btn.set_sensitive(prior is not None); actions.append(old_btn)
                live_btn=button("Compare live",lambda pid=point["id"],path=e["path"]:self.tm_compare_live(pid,path))
                live_btn.set_sensitive(self.connected); actions.append(live_btn)
                card.append(actions)
                card.append(Gtk.Separator())
            card.append(button("Delete point",lambda pid=point["id"]:self.tm_delete(pid)))
            exp.set_child(card); panel.append(exp)
        if not doc["points"]: panel.append(label("No recovery points yet. Create one after adding your chosen files.","muted",True))

    def tm_track(self,path,from_files=False):
        if not self.tm_access(): return
        p=self.selected
        try:
            path=tracked_path(path.strip())
            track(self.store.root,p.id,self.tm_scope(p),path,pro=self.pro)
            self.tm_drift={}
            self.tm_note="Tracked "+path+" • file contents have not been read yet."
            if from_files: self.stack.set_visible_child_name("time_machine")
            self.render_time_machine()
        except (HarborError,OSError) as exc: self.alert("Cannot track file",exc)

    def tm_untrack(self,path):
        if not self.tm_access(): return
        p=self.selected
        try:
            track(self.store.root,p.id,self.tm_scope(p),path,pro=self.pro,remove=True)
            self.tm_drift={}
            self.tm_note="Untracked file. Existing recovery points are retained."
            self.render_time_machine()
        except (HarborError,OSError) as exc: self.alert("Cannot untrack file",exc)

    def tm_check_changes(self):
        if not self.tm_access(connected=True): return
        p=self.selected
        try:
            doc=self.tm_doc(); paths=doc["tracked"]; cmd=capture_command(paths)
        except (HarborError,OSError) as exc: self.alert("Cannot check changes",exc); return
        def fn(runner,_sudo):
            if not self.pro or self.closed: return None
            try:
                entries=parse_capture(runner(cmd,None,35,False),paths)
                return check_drift(doc,entries) # Retain statuses, not live bytes.
            except HarborError: return None
        def done(states):
            if self.selected!=p or not self.pro: return
            self.tm_drift=states or {}
            self.tm_note=("Change check completed • "+datetime.datetime.now().strftime("%H:%M:%S")+" • nothing captured" if states is not None else
                          "Change check incomplete. No recovery point was created.")
            self.render_time_machine()
        self.run_management(fn,done,lambda _e:self.tm_job_failed("Change check did not complete; no files were changed."),pro=True)

    def tm_capture_dialog(self):
        if not self.tm_access(connected=True): return
        p=self.selected
        try: doc=load_archive(self.store.root,p.id,self.tm_scope(p))
        except (HarborError,OSError) as exc: self.alert("Archive unavailable",exc); return
        if not doc["tracked"] or len(doc["points"])>=POINT_LIMIT: return self.alert("Cannot capture","Track files and ensure a recovery point slot is free.")
        d=Adw.MessageDialog(transient_for=self,modal=True,heading="Create recovery point",
            body=f"Capture {len(doc['tracked'])} explicitly tracked files over SSH. Files are read one after another, not atomically. Local copies may contain configuration secrets; do not track secrets you cannot store unencrypted.")
        entry=Gtk.Entry(placeholder_text="e.g. Before updating containers",text="Recovery point "+datetime.datetime.now().strftime("%b %d %H:%M"))
        d.set_extra_child(entry); d.add_response("cancel","Cancel"); d.add_response("capture","Capture")
        d.set_response_appearance("capture",Adw.ResponseAppearance.SUGGESTED)
        d.set_close_response("cancel"); self.tm_dialog=d
        def response(_d,r):
            self.tm_dialog=None
            if r!="capture" or self.selected!=p or not self.tm_access(connected=True): return
            try: name=point_label(entry.get_text())
            except HarborError as exc: self.alert("Invalid name",exc); return
            self.tm_capture(p,name,doc["tracked"])
        d.connect("response",response); d.present()

    def tm_capture(self,p,name,paths):
        if self.selected!=p or not self.tm_access(connected=True): return
        try: scope=self.tm_scope(p); cmd=capture_command(paths)
        except HarborError as exc: self.alert("Cannot capture",exc); return
        def fn(runner,_sudo):
            if not self.pro or self.closed: return None,[],"Pro or the app session is no longer active."
            result=runner(cmd,None,35,False)
            try: entries=parse_capture(result,paths)
            except HarborError as exc: return None,[],str(exc)
            if not any(e["status"]=="ok" for e in entries): return None,entries,"No files captured; no recovery point was created."
            if not self.pro or self.closed: return None,[],"Pro or the app session is no longer active; no point was saved."
            try: return add_point(self.store.root,p.id,scope,name,entries,pro=self.pro),entries,""
            except (HarborError,OSError) as exc: return None,entries,str(exc)
        def done(value):
            if self.selected!=p or not self.pro: return
            point,entries,error=value
            self.tm_drift={}
            if point:
                ok=sum(e["status"]=="ok" for e in entries)
                self.tm_note=f"Saved recovery point • {ok}/{len(entries)} files captured."
            else:
                missed="; ".join(e["path"]+": "+ERRORS[e["code"]] for e in entries if e["status"]=="error")
                self.tm_note=error+(" "+missed if missed else "")
            self.render_time_machine(); self.management_done(self.tm_note)
        self.run_management(fn,done,lambda _e:self.tm_job_failed("Capture did not complete. Reconnect and try again; check existing recovery points."),pro=True)

    def tm_job_failed(self,message):
        self.tm_note=message
        self.tm_drift={}
        self.render_time_machine()
        if self.pro: self.alert("Time Machine",message)

    def tm_doc(self):
        p=self.selected
        return load_archive(self.store.root,p.id,self.tm_scope(p))

    def tm_view(self,point_id,path):
        if not self.tm_access(): return
        try:
            entry=get_entry(self.tm_doc(),point_id,path)
            self.tm_review("Saved configuration",path,entry_bytes(entry).decode("utf-8"),None)
        except (HarborError,OSError) as exc: self.alert("Cannot view configuration",exc)

    def tm_compare_prior(self,point_id,path):
        if not self.tm_access(): return
        try:
            doc=self.tm_doc(); saved=get_entry(doc,point_id,path)
            prior=prior_entry(doc,point_id,path)
            if prior is None: return
            diff,_complete=compare(prior[1],saved,"Earlier point","Selected point")
            self.tm_review("Saved version comparison",path,diff,None)
        except (HarborError,OSError) as exc: self.alert("Cannot compare configuration",exc)

    def tm_compare_live(self,point_id,path):
        if not self.tm_access(connected=True): return
        p=self.selected
        try: saved=get_entry(self.tm_doc(),point_id,path); cmd=capture_command([path])
        except (HarborError,OSError) as exc: self.alert("Cannot compare configuration",exc); return
        def fn(runner,_sudo):
            if not self.pro or self.closed: return None
            try: return parse_capture(runner(cmd,None,35,False),[path])[0]
            except HarborError: return None
        def done(current):
            if self.selected!=p or not self.pro: return
            if current is None: return self.alert("Live comparison unavailable","Could not read the remote configuration. Reconnect or verify Python 3.")
            if current["status"]!="ok": return self.alert("Live comparison unavailable",ERRORS[current["code"]])
            try: diff,complete=compare(current,saved)
            except HarborError as exc: return self.alert("Comparison failed",exc)
            same=current["sha256"]==saved["sha256"]
            can_restore=(complete and not same and current["restorable"])
            message=("Current → selected saved version. CR line endings are shown as ␍. "+("Files already match." if same else
                "Direct restore available after review." if can_restore else
                "Direct restore unavailable for this path, file metadata or comparison size."))
            callback=(lambda:self.tm_restore_confirm(p,point_id,path,current,saved["sha256"])) if can_restore else None
            self.tm_review("Live configuration comparison",path,diff,callback,message)
        self.run_management(fn,done,lambda _e:self.tm_job_failed("Live comparison failed; no file was changed."),pro=True)

    def tm_review(self,title,path,text,restore_callback,description="Review configuration text locally. It may contain secrets."):
        if not self.tm_access(): return
        self.close_time_machine_dialog()
        d=Gtk.Window(title=title,transient_for=self,modal=True,default_width=900,default_height=600)
        content=box(spacing=10); content.set_margin_top(16); content.set_margin_bottom(16); content.set_margin_start(16); content.set_margin_end(16)
        content.append(label(path,"section",True,selectable=True))
        content.append(label(description,"muted",True))
        view=Gtk.TextView(editable=False,monospace=True,wrap_mode=Gtk.WrapMode.NONE)
        view.get_buffer().set_text(text)
        area=Gtk.ScrolledWindow(hscrollbar_policy=Gtk.PolicyType.AUTOMATIC,vscrollbar_policy=Gtk.PolicyType.AUTOMATIC)
        area.set_child(view); area.set_vexpand(True); content.append(area)
        actions=box(False,8)
        actions.append(button("Close",d.close))
        if restore_callback is not None:
            def proceed():
                d.close()
                restore_callback()
            actions.append(button("Review restore…",proceed,"suggested-action"))
        content.append(actions); d.set_child(content)
        def closed(*_):
            if self.tm_dialog is d: self.tm_dialog=None
            view.get_buffer().set_text("")
            return False
        d.connect("close-request",closed)
        self.tm_dialog=d; d.present()

    def tm_restore_confirm(self,p,point_id,path,current,target_sha):
        if self.selected!=p or not self.tm_access(connected=True): return
        try:
            doc=self.tm_doc()
            if len(doc["points"])>=POINT_LIMIT: raise HarborError("Delete a recovery point before restoring so the rollback point can be saved.")
            if get_entry(doc,point_id,path)["sha256"]!=target_sha: raise HarborError("Saved recovery point changed. Review again.")
        except (HarborError,OSError) as exc: self.alert("Cannot restore",exc); return
        self.confirm("Replace this configuration file?",
            path+"\n\nA local rollback point of the reviewed current file will be saved first. The server must still match the reviewed checksum and identity. This replaces only the selected existing file; no services restart. Stop concurrent editors/writers before proceeding. The restored configuration may require separate validation or a manual reload.",
            lambda:self.tm_restore(p,point_id,path,current,target_sha),"Restore file",True)

    def tm_restore(self,p,point_id,path,current,target_sha):
        if self.selected!=p or not self.tm_access(connected=True): return
        try: scope=self.tm_scope(p)
        except HarborError as exc: self.alert("Cannot restore",exc); return
        def active():
            try: return bool(self.pro and not self.closed and self.selected==p and self.profile_allowed(p) and self.tm_scope(p)==scope)
            except HarborError: return False
        def fn(runner,_sudo):
            try:
                if get_entry(load_archive(self.store.root,p.id,scope),point_id,path)["sha256"]!=target_sha:
                    return "refused","Saved target changed; review again.",None
                return perform_restore(self.store.root,p.id,scope,point_id,path,current,runner,active)
            except (HarborError,OSError) as exc: return "refused",str(exc)+" No replacement was attempted.",None
        def done(value):
            state,msg,backup=value
            if self.selected!=p: return
            self.tm_drift={}
            self.tm_note=msg+(" A local pre-restore recovery point was saved." if backup else "")
            self.render_time_machine()
            self.alert("Restore verified" if state=="restored" else "Restore "+state,self.tm_note)
        self.run_management(fn,done,lambda _e:self.tm_job_failed("Restore outcome unknown. Check the remote file and local pre-restore point before retrying."),pro=True)

    def tm_delete(self,point_id):
        if not self.tm_access(): return
        p=self.selected
        def remove():
            if self.selected!=p or not self.tm_access(): return
            try:
                delete_point(self.store.root,p.id,self.tm_scope(p),point_id,pro=self.pro)
                self.tm_drift={}
                self.tm_note="Recovery point deleted locally. The remote server was not changed."
                self.render_time_machine()
            except (HarborError,OSError) as exc: self.alert("Cannot delete point",exc)
        self.confirm("Delete recovery point?","This permanently removes this local saved version only. The tracked list and remote files are unchanged.",remove,"Delete",True)
