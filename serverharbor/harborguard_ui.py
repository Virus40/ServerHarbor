"""HarborGuard GTK panel. All server access is via existing pinned SSH jobs."""
import datetime
import time
from gi.repository import Gtk
from .core import HarborError, sudo_needs_password
from .harborguard import (BASIC,ADVANCED,NAMES,scan_command,parse_scan,section,docker_admin_command,
                         findings,coverage,load_history,record_scan,history_path)
from .widgets import box,label,button,clear

STATUS={"ok":"Checked","unavailable":"Tool unavailable","inaccessible":"Command failed / access unavailable",
        "invalid":"Invalid or incomplete result","partial":"Partial metrics / filesystem coverage"}

class HarborGuardMixin:
    def reset_guard(self):
        self.guard_report={}
        self.guard_running=False
        self.guard_auto=False
        self.guard_next=0
        self.guard_note=""
        self.guard_history=None
        self.render_guard()

    def render_guard(self):
        page=self.guard_page
        clear(page)
        page.append(label("HarborGuard","heading"))
        page.append(label("Read-only health checks and change intelligence over SSH.","muted",True))
        if not self.selected or not self.profile_allowed(self.selected):
            page.append(label("Select an available server to scan.","muted",True))
            return
        if not self.connected:
            page.append(label("Connect to your server to begin.","muted",True))
            if self.guard_note: page.append(label(self.guard_note,"warning",True))
            page.append(button("Connect",self.refresh,"suggested-action"))
            if self.pro: self.render_guard_timeline(page)
            return
        tools=box(False,8)
        scan=button("Scan server",self.scan_guard,"suggested-action")
        scan.set_sensitive(not self.guard_running)
        tools.append(scan)
        if self.pro:
            auto=Gtk.CheckButton(label="60s auto-scan",active=self.guard_auto)
            auto.connect("toggled",lambda w:self.set_guard_auto(w.get_active()))
            tools.append(auto)
        page.append(tools)
        if self.guard_running: page.append(label("Scanning server…","muted",True))
        if self.guard_note: page.append(label(self.guard_note,"warning",True))
        report=self.guard_report
        if report:
            visible={k:v for k,v in report.items() if k in BASIC or self.pro}
            issues=findings(visible)
            done,total=coverage(visible,self.pro)
            critical=sum(1 for x in issues if x["level"]=="critical")
            title=("Issues detected" if issues else "No issues detected in completed checks" if done else "No completed checks")
            summary=box(css="card",spacing=6)
            summary.append(label(title,"section",True))
            summary.append(label(f"{critical} critical • {len(issues)-critical} warnings • {done}/{total} checks completed",
                                 "warning" if issues or done<total else "good",True))
            if done<total: summary.append(label("Some checks are unavailable or incomplete. This is not an all-clear.","muted",True))
            summary.append(label("Observations are point-in-time, not proof of a cause or continuous health.","muted",True))
            page.append(summary)
            if issues:
                page.append(label("Findings","section"))
                for i in issues[:80]:
                    card=box(css="card",spacing=5)
                    card.append(label(("Critical · " if i["level"]=="critical" else "Warning · ")+i["title"],"warning",True))
                    card.append(label(i["evidence"],wrap=True,selectable=True))
                    card.append(label(i["advice"],"muted",True))
                    dest={"metrics":"overview","services":"services","docker":"containers"}[i["kind"]]
                    card.append(button("Open "+{"metrics":"Overview","services":"Services","docker":"Containers"}[i["kind"]],
                                       lambda n=dest:self.stack.set_visible_child_name(n)))
                    page.append(card)
                if len(issues)>80: page.append(label(f"{len(issues)-80} additional findings; review the relevant inventory.","muted",True))
            page.append(label("Check coverage","section"))
            checks=box(css="card",spacing=6)
            for k in BASIC+(ADVANCED if self.pro else ()):
                s=visible.get(k,{})
                row=box(spacing=3)
                state=s.get("status")
                detail=STATUS.get(state,"Not yet checked")
                if state=="partial" and k=="metrics": detail+=" • root or filesystem rows missing"
                if state=="ok":
                    if k!="metrics": detail+=f" • {len(s['data'])} entries"
                    else: detail+=f" • {len(s['data']['disks'])} filesystems"
                if s: detail+=" • "+datetime.datetime.fromtimestamp(s["time"]).strftime("%H:%M:%S")
                if s.get("scope")=="sudo": detail+=" • sudo"
                row.append(label(NAMES[k],"section"))
                row.append(label(detail,"good" if state=="ok" else "muted",True))
                if k=="docker" and state not in ("ok","unavailable"):
                    row.append(button("Authorize Docker scan",self.guard_docker_authorize))
                checks.append(row)
            page.append(checks)
            if self.pro:
                for kind in ADVANCED:
                    s=visible.get(kind,{})
                    if s.get("status")=="ok":
                        self.guard_inventory(page,kind,s["data"])
        else:
            page.append(label("Scan to check CPU, memory, storage, systemd and Docker. No changes will be made.","muted",True))
        if self.pro:
            self.render_guard_timeline(page)
        else:
            upsell=box(css="card",spacing=5)
            upsell.append(label("HarborGuard Pro","section"))
            upsell.append(label("Track installed package versions, listening sockets, service and container changes. Keep a local observation timeline and enable automatic scans when this tab is open.","muted",True))
            upsell.append(button("View Pro",self.open_billing))
            page.append(upsell)

    def guard_inventory(self,panel,kind,data):
        exp=Gtk.Expander(label="View "+NAMES[kind].lower())
        content=box(css="card",spacing=5)
        search=Gtk.SearchEntry(placeholder_text="Filter "+NAMES[kind].lower())
        content.append(search)
        rows=box(spacing=3); content.append(rows)
        def populate(*_):
            clear(rows)
            query=search.get_text().casefold()
            shown=0; count=0
            for name,value in sorted(data.items()):
                detail=" / ".join(value) if isinstance(value,list) else value
                if query not in (name+" "+detail).casefold(): continue
                count+=1
                if shown<80:
                    rows.append(label(name+(" • "+detail if kind=="packages" else ""),wrap=True,selectable=True))
                    shown+=1
            rows.prepend(label(f"{count} matching entries • showing {shown}","muted",True))
        search.connect("search-changed",populate)
        populate()
        exp.set_child(content); panel.append(exp)

    def set_guard_auto(self,active):
        self.guard_auto=bool(active and self.pro)
        self.guard_next=time.monotonic()+60

    def scan_guard(self):
        p=self.selected
        if not self.management_guard(): return
        pro=bool(self.pro)
        self.guard_running=True
        self.guard_note=""
        self.loaded_pages.add("guard")
        self.guard_next=time.monotonic()+60
        self.render_guard()
        def completed(payload):
            if self.selected!=p: return
            report,error=payload
            if error:
                failed(error)
                self.status.set_text("Connected")
                self.bottom.set_text("HarborGuard scan incomplete • SSH connected")
                return
            self.guard_running=False
            self.guard_report={k:v for k,v in report.items() if k in BASIC or self.pro}
            self.guard_note=""
            if pro and self.pro and self.profile_allowed(p):
                self.save_guard_observation(p,report)
            if not self.pro: self.guard_auto=False
            self.render_guard()
            self.status.set_text("Connected")
            self.bottom.set_text("HarborGuard scan completed • no server changes")
        def failed(_error):
            self.guard_running=False
            self.guard_auto=False
            self.guard_report={}
            self.guard_note="Scan did not complete. Retry when connected; no observation was saved."
            self.render_guard()
        # A failed scan is never reinterpreted as healthy, and no partial
        # response reaches the timeline.
        def transform(result):
            try: return parse_scan(result,pro),None
            except HarborError as exc: return None,str(exc)
        self.remote_job(p,scan_command(pro),transform,completed,
                        safe_retry=True,on_error=failed)

    def guard_docker_authorize(self):
        p=self.selected
        if not self.management_guard() or not self.guard_report: return
        self.confirm("Authorize read-only Docker scan?",
                     "Uses existing server sudo authorization to list containers only. No permissions or containers are changed. The password is not stored.",
                     lambda:self.request_admin_password(p,lambda:self.guard_docker_scan(p),allow_passwordless=True),
                     "Authorize")

    def guard_docker_scan(self,p):
        if self.selected!=p or not self.management_guard() or not self.guard_report: return
        pw=self.sudo_passwords.get(p.id)
        pro=bool(self.pro)
        self.guard_running=True; self.guard_note=""
        self.render_guard()
        def completed(result):
            if self.selected!=p: return
            if sudo_needs_password(result): self.sudo_passwords.pop(p.id,None)
            s=section("docker",result[0],result[1],scope="sudo")
            self.guard_running=False
            self.guard_report["docker"]=s
            if s["status"]!="ok":
                self.guard_note="Authorized Docker inventory did not complete. Check server sudo permissions; normal access is unchanged."
            if pro and self.pro and self.profile_allowed(p): self.save_guard_observation(p,{"docker":s})
            self.render_guard()
            self.status.set_text("Connected")
            self.bottom.set_text("Docker check finished • no server changes")
        def failed(_error):
            self.guard_running=False
            self.guard_note="Docker check did not complete; previous scan is unchanged."
            self.guard_auto=False
            self.render_guard()
        self.fetch(docker_admin_command(pw is not None),completed,on_error=failed,sudo_password=pw)

    def save_guard_observation(self,p,report):
        if not self.pro or not self.profile_allowed(p): return
        try: self.guard_history=record_scan(self.store.root,p.id,report,pro=self.pro)
        except (HarborError,OSError) as exc: self.guard_note=str(exc)

    def render_guard_timeline(self,panel):
        if not self.pro or not self.selected or not self.profile_allowed(self.selected): return
        timeline=box(css="card",spacing=6)
        timeline.append(label("Change timeline","section"))
        timeline.append(label("Changes observed between successful scans. Times show when a change was detected, not when it occurred. Missing checks do not erase prior baselines.","muted",True))
        try:
            doc=load_history(self.store.root,self.selected.id)
        except HarborError as exc:
            timeline.append(label(str(exc),"warning",True)); panel.append(timeline); return
        events=doc["events"]
        if not events: timeline.append(label("Run your first Pro scan to capture a baseline.","muted",True))
        else:
            timeline.append(label(f"{len(events)} retained events • latest {min(40,len(events))} shown","muted",True))
            for event in reversed(events[-40:]):
                try: stamp=datetime.datetime.fromtimestamp(event["time"]).strftime("%b %d %H:%M:%S")
                except (ValueError,OverflowError,OSError): stamp="Unknown time"
                timeline.append(label(stamp+" • "+NAMES[event["kind"]],"caption",True))
                timeline.append(label(event["text"],wrap=True,selectable=True))
            actions=box(False,6)
            actions.append(button("Copy timeline",self.copy_guard_timeline))
            actions.append(button("Clear timeline",self.clear_guard_history))
            timeline.append(actions)
        panel.append(timeline)

    def copy_guard_timeline(self):
        if not self.pro or not self.selected or not self.profile_allowed(self.selected): return
        try:
            doc=load_history(self.store.root,self.selected.id)
            text="\n".join(datetime.datetime.fromtimestamp(e["time"]).isoformat(sep=" ",timespec="seconds")
                           +" | "+NAMES[e["kind"]]+" | "+e["text"] for e in doc["events"])
            self.get_clipboard().set(text)
            self.bottom.set_text("HarborGuard timeline copied.")
        except (HarborError,ValueError,OSError,OverflowError) as exc: self.alert("Could not copy timeline",exc)

    def clear_guard_history(self):
        p=self.selected
        if not self.pro or not self.profile_allowed(p) or self.busy or self.auth_prompt: return
        def remove():
            if not self.pro or self.selected!=p or self.busy or self.auth_prompt: return
            try:
                history_path(self.store.root,p.id).unlink(missing_ok=True)
                self.guard_history=None
                self.render_guard()
            except OSError as exc: self.alert("Could not clear timeline",exc)
        self.confirm("Clear HarborGuard timeline?",
                     "Deletes the local observation baseline and events for this profile. The remote server is not changed.",
                     remove,"Clear",True)
