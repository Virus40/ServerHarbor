"""Server Migration: two verified SSH profiles, reviewed private staging."""
import datetime
import threading
from gi.repository import Gtk, GLib
from .core import HarborError, AuthenticationError, run_remote
from .credentials import resolve_password
from .time_machine import scope_for
from .migration import (preview,execute,inspect,compose_paths,roots_check,load_journal,journal_path,PLAN_AGE)
from .widgets import box,label,button,clear

def size(n):
    if n>=1024**2: return f"{n/1024**2:.1f} MiB"
    if n>=1024: return f"{n/1024:.1f} KiB"
    return f"{n} bytes"

class MigrationMixin:
    def reset_migration(self):
        self.migration_plan=None
        self.migration_inspection=None
        self.migration_target=None
        self.migration_paths=""
        self.migration_note=""
        self.migration_running=False
        self.migration_stop=None
        self.render_migration()

    def migration_scope(self,p):
        if self.smoke: return scope_for(p.destination,b"synthetic-only")
        try: return scope_for(p.destination,self.store.known_hosts(p).read_bytes())
        except OSError as exc: raise HarborError("Verify both SSH host keys before migration.") from exc

    def migration_access(self):
        return self.management_guard(pro=True)

    def migration_targets(self,p):
        return [s for s in self.servers if s.id!=p.id and (s.host,s.port)!=(p.host,p.port)]

    def render_migration(self):
        panel=self.migration_page
        clear(panel)
        panel.append(label("Server Migration","heading"))
        if not self.pro:
            card=box(css="card",spacing=8)
            card.append(label("Server Migration • Pro","section"))
            card.append(label("Preview a move between your servers, copy selected configurations and data to private staging, and verify file checksums before manual cutover.","muted",True))
            card.append(button("View Pro",self.open_billing,"suggested-action")); panel.append(card); return
        p=self.selected
        if not p or not self.profile_allowed(p):
            panel.append(label("Select the source server.","muted",True)); return
        panel.append(label("Copy selected files and directories to another Linux server. Source stays unchanged; destination is a new staging folder. No automatic service cutover.","muted",True))
        targets=self.migration_targets(p)
        if self.migration_running:
            card=box(css="card",spacing=8)
            self.migration_progress_label=label(self.migration_note or "Preparing migration…","section",True)
            card.append(self.migration_progress_label)
            self.migration_bar=Gtk.ProgressBar(show_text=True)
            self.migration_bar.set_fraction(getattr(self,"migration_fraction",0))
            card.append(self.migration_bar)
            card.append(button("Stop after current request",self.stop_migration))
            panel.append(card)
            return
        if not targets:
            panel.append(label("Add and connect a second Linux server, then select the source again.","muted",True))
            panel.append(button("Add destination server",self.add_server,"suggested-action"))
            if self.smoke or self.store.trusted(p): self.render_migration_history(panel,p)
            return
        if self.migration_target not in {s.id for s in targets}: self.migration_target=targets[0].id
        target=next(s for s in targets if s.id==self.migration_target)
        card=box(css="card",spacing=8)
        card.append(label("1. Choose destination","section"))
        card.append(label("Source: "+p.name+" • "+p.destination,wrap=True))
        dropdown=Gtk.DropDown.new_from_strings([s.name+" • "+s.destination for s in targets])
        dropdown.set_selected(targets.index(target)); card.append(dropdown)
        trust=bool(self.smoke or self.store.trusted(target))
        info=label("Destination host key verified." if trust else "Select the destination in the sidebar, connect and verify its host key first.","good" if trust else "warning",True)
        card.append(info)
        inspect_btn=button("Inspect servers & discover Compose projects",self.inspect_migration)
        inspect_btn.set_sensitive(self.connected and trust and not self.busy and not self.auth_prompt)
        card.append(inspect_btn)
        inspection=self.migration_inspection
        if inspection and inspection["target_id"]==target.id:
            for title,v in (("Source",inspection["source"]),("Destination",inspection["target"])):
                card.append(label(f"{title} • {v['hostname']} • {v['arch']} • Docker {'available' if v['docker'] else 'not found'} • Compose {'available' if v['compose'] else 'not found'}","muted",True))
            source=inspection["source"]
            if source["project_status"]!="checked":
                card.append(label("Source Compose project inventory unavailable or inaccessible.","muted",True))
            elif not source["projects"]:
                card.append(label("No Compose projects reported by the source.","muted",True))
            else:
                for project in source["projects"]:
                    card.append(label(project["name"]+" • "+project["files"],wrap=True,selectable=True))
                    paths=compose_paths(project)
                    if paths:
                        card.append(button("Select these Compose paths",lambda paths=paths:self.add_compose_paths(paths)))
        card.append(label("2. Select source paths","section"))
        card.append(label("Enter one absolute file or directory path per line. Up to 8 selections, 512 entries, 128 MiB per file and 512 MiB total. Sensitive key directories, .env names, symlinks and special files are refused.","muted",True))
        view=Gtk.TextView(monospace=True,wrap_mode=Gtk.WrapMode.WORD_CHAR)
        view.set_size_request(-1,100); view.get_buffer().set_text(self.migration_paths)
        card.append(view)
        if not self.connected and not self.smoke: card.append(button("Connect source",self.refresh))
        scan=button("Preview migration (read-only)",self.preview_migration,"suggested-action")
        card.append(scan)
        def inputs_valid():
            try: roots_check([x.strip() for x in self.migration_paths.splitlines() if x.strip()]); paths_ok=True
            except HarborError: paths_ok=False
            return paths_ok and self.connected and trust and not self.busy and not self.auth_prompt
        scan.set_sensitive(inputs_valid())
        panel.append(card)
        if self.migration_note: panel.append(label(self.migration_note,"muted",True,selectable=True))
        result_card=box(spacing=8); panel.append(result_card)
        plan=self.migration_plan
        def invalidate():
            self.migration_plan=None
            clear(result_card)
            scan.set_sensitive(inputs_valid())
        def changed_target(w,*_):
            i=w.get_selected()
            if i>=len(targets): return
            self.migration_target=targets[i].id
            self.migration_plan=None
            self.migration_inspection=None
            self.migration_note=""
            self.render_migration()
        dropdown.connect("notify::selected",changed_target)
        def changed_paths(buf):
            self.migration_paths=buf.get_text(buf.get_start_iter(),buf.get_end_iter(),False)
            invalidate()
        view.get_buffer().connect("changed",changed_paths)
        dropdown.set_sensitive(not self.busy and not self.auth_prompt)
        view.set_editable(not self.busy and not self.auth_prompt)
        if plan and plan["target_id"]==target.id:
            self.render_migration_plan(result_card,plan)
        if self.smoke or self.store.trusted(p):
            self.render_migration_history(panel,p)

    def render_migration_plan(self,card,plan):
        details=box(css="card",spacing=8)
        details.append(label("3. Review migration plan","section"))
        source,target=plan["source"],plan["target"]
        files=sum(e["kind"]=="file" for e in plan["entries"])
        details.append(label(f"{files} files • {len(plan['entries'])-files} directories • {size(plan['total'])} to copy","section",True))
        for title,v in (("Source",source),("Destination",target)):
            details.append(label(title+" • "+v["hostname"]+" • "+v["arch"],"section",True))
            details.append(label("Docker: "+("available" if v["docker"] else "not found")+" • Compose: "+("available" if v["compose"] else "not found")+" • Package manager: "+v["packages"],"muted",True))
            if v["project_status"]!="checked": details.append(label("Compose project inventory unavailable or inaccessible.","muted",True))
            elif v["projects"]:
                exp=Gtk.Expander(label=f"Discovered Compose projects ({len(v['projects'])})")
                projects=box(spacing=4)
                for item in v["projects"]: projects.append(label(item["name"]+" • "+item["files"],wrap=True,selectable=True))
                exp.set_child(projects); details.append(exp)
        details.append(label("Destination free space: "+size(target["free"]),"good",True))
        if not source["identity"] or not target["identity"]:
            details.append(label("Machine identity could not be compared on both servers. Verify that the endpoints are different.","warning",True))
        if source["arch"]!=target["arch"]: details.append(label("Architectures differ. Files are transferable, but images and binaries may be incompatible.","warning",True))
        if source["compose"] and not target["compose"]: details.append(label("Compose is not available on destination. Install it separately using Setup before manual deployment.","warning",True))
        exp=Gtk.Expander(label=f"Selected inventory ({len(plan['entries'])} entries)")
        listing=box(spacing=4)
        for e in plan["entries"][:100]:
            listing.append(label(e["path"]+(" • "+size(e["token"]["size"]) if e["kind"]=="file" else " • directory"),wrap=True,selectable=True))
        if len(plan["entries"])>100: listing.append(label("First 100 entries shown; copy the manifest for the full list.","muted",True))
        exp.set_child(listing); details.append(exp)
        details.append(label("Staging location","section"))
        details.append(label(target["home"]+"/ServerHarbor-migrations/"+plan["id"]+"/files/",wrap=True,selectable=True))
        details.append(label("Paths are reconstructed beneath this folder. No existing file is replaced. Only file contents are copied (private permissions); ownership, links, executable bits, ACLs and live databases are not migrated as a consistent application snapshot. Config files can contain secrets; review before copying.","muted",True))
        row=box(False,8)
        row.append(button("Copy manifest",lambda:self.copy_migration_plan(plan)))
        start=button("Review & stage transfer",lambda:self.review_migration(plan),"suggested-action")
        start.set_sensitive(not self.smoke and not self.busy and self.connected)
        row.append(start); details.append(row)
        card.append(details)

    def migration_runners(self,src,dst,scopes):
        # Keep logins scoped to their exact profiles; never forward either
        # password or SSH agent to the other machine.
        source_pw,_=resolve_password(self.keyring,self.store,src,self.passwords.get(src.id))
        target_pw,_=resolve_password(self.keyring,self.store,dst,self.passwords.get(dst.id))
        def runner(p,pw,scope,role):
            def call(cmd,data,timeout):
                if self.migration_scope(p)!=scope: raise HarborError(role+" host key or account changed.")
                try: return run_remote(p,self.store,cmd,timeout=timeout,password=pw,input_bytes=data)
                except AuthenticationError as exc:
                    raise HarborError(role+" sign-in required. Select that server, connect normally, then return to Migration.") from exc
                except HarborError as exc:
                    # Do not show arbitrary remote output, which may include file bytes.
                    raise HarborError(role+" SSH request did not complete. Check the connection and Python 3.") from exc
            return call
        return runner(src,source_pw,scopes[0],"Source"),runner(dst,target_pw,scopes[1],"Destination")

    def migration_pair(self):
        p=self.selected
        if not self.migration_access(): return None
        dst=next((s for s in self.migration_targets(p) if s.id==self.migration_target),None)
        if dst is None or not self.store.trusted(dst): self.alert("Verify destination","Connect to and verify the destination profile first."); return None
        return p,dst

    def start_migration_job(self,p,dst,fn,done):
        self.migration_stop=threading.Event()
        self.migration_running=True; self.migration_fraction=0
        self.render_migration()
        stop=self.migration_stop
        def active():
            return not self.closed and self.pro and not stop.is_set() and self.selected==p
        def job():
            if not active(): raise HarborError("Migration stopped or Pro is inactive.")
            scopes=(self.migration_scope(p),self.migration_scope(dst))
            runners=self.migration_runners(p,dst,scopes)
            return fn(runners,scopes,active)
        def complete(value):
            self.migration_running=False
            if not self.closed and self.selected==p and self.pro: done(value)
            self.render_migration()
        def failed(error):
            self.migration_running=False; self.migration_plan=None
            self.migration_note="Migration not confirmed. "+str(error)[:400]
            self.render_migration()
        self.work(job,complete,on_error=failed)

    def add_compose_paths(self,paths):
        if self.busy or not self.pro: return
        current=[x.strip() for x in self.migration_paths.splitlines() if x.strip()]
        combined=list(dict.fromkeys(current+paths))
        try: roots_check(combined)
        except HarborError as exc: return self.alert("Review selected paths",exc)
        self.migration_paths="\n".join(combined)
        self.migration_plan=None
        self.migration_note="Discovered Compose paths added. Review and edit the selection; no data has been copied."
        self.render_migration()

    def inspect_migration(self):
        pair=self.migration_pair()
        if not pair: return
        p,dst=pair
        self.migration_plan=None; self.migration_inspection=None
        self.migration_note="Inspecting both servers (read-only)…"
        def fn(runners,scopes,active): return inspect(*runners,*scopes,p.id,dst.id,active)
        def done(result):
            self.migration_inspection=result
            self.migration_note="Inspection complete. Choose source files or discovered Compose paths."
            self.management_done(self.migration_note)
        self.start_migration_job(p,dst,fn,done)

    def preview_migration(self):
        pair=self.migration_pair()
        if not pair: return
        p,dst=pair
        try: roots=roots_check([x.strip() for x in self.migration_paths.splitlines() if x.strip()])
        except HarborError as exc: return self.alert("Invalid migration selection",exc)
        self.migration_plan=None
        self.migration_note="Read-only preview: checking SSH endpoints and hashing selected files…"
        def fn(runners,scopes,active): return preview(*runners,roots,*scopes,p.id,dst.id,active)
        def done(plan):
            self.migration_plan=plan
            self.migration_inspection=plan
            self.migration_note="Preview complete. No destination files or directories were created."
            self.management_done(self.migration_note)
        self.start_migration_job(p,dst,fn,done)

    def copy_migration_plan(self,plan):
        if not self.pro or not self.selected or self.migration_plan is not plan: return
        text="Migration plan "+plan["id"]+"\nDestination "+plan["target"]["hostname"]+"\n"
        text+="\n".join(e["path"]+" | "+(e["sha256"] or "directory") for e in plan["entries"])
        self.get_clipboard().set(text)

    def review_migration(self,plan):
        import time
        pair=self.migration_pair()
        if not pair or self.migration_plan is not plan: return
        p,dst=pair
        if not 0<=int(time.time())-plan["time"]<=PLAN_AGE:
            self.migration_plan=None; self.render_migration()
            return self.alert("Preview expired","Generate a fresh migration preview.")
        self.confirm("Stage migration to "+dst.name+"?",
                     f"Copy {size(plan['total'])} into a NEW private directory on {dst.destination}.\n\n"
                     "This copies reviewed file contents only. Source stays unchanged; no containers or services are deployed, and no existing destination files are replaced. If stopped or interrupted, partial staging remains for manual inspection. Live data may change during transfer.",
                     lambda:self.stage_migration(p,dst,plan),"Stage verified transfer")

    def stage_migration(self,p,dst,plan):
        if self.selected!=p or self.migration_plan is not plan or not self.migration_access(): return
        self.migration_plan=None
        self.migration_note="Rechecking the reviewed plan before staging…"
        def fn(runners,scopes,active):
            if scopes!=(plan["source_scope"],plan["target_scope"]) or dst.id!=plan["target_id"]: raise HarborError("Source or destination changed; preview again.")
            return execute(plan,self.store.root,*runners,active,lambda n,t,msg:GLib.idle_add(self.migration_progress,n,t,msg))
        def done(row):
            self.migration_note=row["status"].capitalize()+" • "+row["detail"]+"\n"+row["stage"]
            self.management_done("Migration "+row["status"]+" • no automatic cutover")
        self.start_migration_job(p,dst,fn,done)

    def migration_progress(self,copied,total,message):
        if self.closed or not self.migration_running: return False
        self.migration_fraction=min(1,copied/total) if total else 0
        self.migration_note=message+" • "+size(copied)+" / "+size(total)
        if hasattr(self,"migration_bar"):
            self.migration_bar.set_fraction(self.migration_fraction)
            self.migration_progress_label.set_text(self.migration_note)
        return False

    def stop_migration(self):
        if self.migration_stop:
            self.migration_stop.set()
            self.migration_note="Stopping after the current SSH request. Partial staging may remain."
            self.render_migration()

    def render_migration_history(self,panel,p):
        card=box(css="card",spacing=6)
        card.append(label("Migration history","section"))
        try: rows=load_journal(self.store.root,p.id,self.migration_scope(p))
        except (HarborError,OSError) as exc: card.append(label(str(exc),"warning",True)); panel.append(card); return
        if not rows: card.append(label("No migration attempts for this source.","muted",True))
        for r in rows[:10]:
            stamp=datetime.datetime.fromtimestamp(r["time"]).strftime("%b %d %H:%M")
            card.append(label(stamp+" • "+r["target"]+" • "+r["status"],"section",True))
            card.append(label(r["detail"]+"\n"+r["stage"],"muted",True,selectable=True))
        if rows:
            card.append(button("Copy history",lambda:self.get_clipboard().set("\n".join(r["status"]+" | "+r["stage"]+" | "+r["detail"] for r in rows))))
            def clear_history():
                if not self.pro or self.selected!=p or self.busy: return
                try:
                    for r in rows: journal_path(self.store.root,p.id,r["id"]).unlink(missing_ok=True)
                except OSError as exc: return self.alert("Cannot clear local history",exc)
                self.render_migration()
            card.append(button("Clear local migration history",lambda:self.confirm("Clear migration history?","Copies on the destination are not deleted. Copy the history first if you need the staging paths.",clear_history,"Clear",True)))
        panel.append(card)
