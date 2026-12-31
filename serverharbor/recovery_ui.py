"""Intelligent Recovery, explicitly reviewed local rules and targeted actions."""
import datetime
import time
from .core import HarborError
from .harborguard import scan_command,parse_scan,NAMES,load_history
from .time_machine import load_archive,capture_command,parse_capture,check_drift
from .recovery import analyze,execute,load_journal,journal_path,acknowledge_uncertain,MAX_AGE
from .widgets import box,label,button,clear

class RecoveryMixin:
    def reset_recovery(self):
        self.recovery_report=None
        self.recovery_note=""
        self.render_recovery()

    def recovery_access(self):
        return self.tm_access(connected=True)

    def render_recovery(self):
        panel=self.recovery_page
        clear(panel)
        panel.append(label("Intelligent Recovery","heading"))
        if not self.pro:
            card=box(css="card",spacing=8)
            card.append(label("Intelligent Recovery • Pro","section"))
            card.append(label("Combine health findings, configuration drift and recent changes into guided incident plans. Review targeted recovery actions and verify results.","muted",True))
            card.append(button("View Pro",self.open_billing,"suggested-action")); panel.append(card); return
        p=self.selected
        if not self.profile_allowed(p):
            panel.append(label("Select an available server.","muted",True)); return
        panel.append(label("Health, change history and tracked configuration checks in one place. Local rules suggest next steps; no AI service or automatic repair.","muted",True))
        tools=box(False,6)
        scan=button("Analyze server",self.scan_recovery,"suggested-action"); scan.set_sensitive(self.connected and not self.busy)
        tools.append(scan)
        if not self.connected: tools.append(button("Connect",self.refresh))
        tools.append(button("Time Machine",lambda:self.stack.set_visible_child_name("time_machine")))
        panel.append(tools)
        if self.recovery_note: panel.append(label(self.recovery_note,"muted",True))
        report=self.recovery_report
        if report:
            recent=0<=int(time.time())-report["time"]<=MAX_AGE
            summary=box(css="card",spacing=5)
            cases=report["cases"]
            critical=sum(c["level"]=="critical" for c in cases)
            summary.append(label("Recovery priorities" if cases else "No issues in completed checks","section"))
            summary.append(label(f"{report['total_cases']} findings • {critical} displayed critical • {report['coverage']}/{report['checks']} checks complete","warning" if cases or report["missing"] else "good",True))
            if report["missing"]: summary.append(label("Incomplete: "+", ".join(NAMES[k] for k in report["missing"]),"muted",True))
            summary.append(label(f"{report['drift_checked']} tracked files checked • {report['drift_unavailable']} unavailable or without baseline","muted",True))
            if not recent: summary.append(label("Analysis expired. Rescan before guided actions.","warning",True))
            panel.append(summary)
            for c in cases:
                card=box(css="card",spacing=7)
                card.append(label(("Critical • " if c["level"]=="critical" else "Review • ")+c["name"],"warning",True))
                card.append(label(c["evidence"],wrap=True,selectable=True))
                if c["related"]:
                    card.append(label("Related changes observed in the last 24 hours (not a proven cause)","section",True))
                    for event in c["related"]:
                        stamp=datetime.datetime.fromtimestamp(event["time"]).strftime("%H:%M")
                        card.append(label(stamp+" • "+event["text"],"muted",True))
                for n,step in enumerate(c["steps"],1): card.append(label(f"{n}. {step}",wrap=True))
                links=box(False,6)
                page={"services":"services","docker":"containers","metrics":"overview","config":"time_machine"}[c["kind"]]
                links.append(button("Review "+{"services":"services","docker":"containers","metrics":"overview","config":"configuration"}[c["kind"]],lambda dest=page:self.stack.set_visible_child_name(dest)))
                if c["command"]:
                    action=button("Review recovery",lambda case=c:self.review_recovery(case))
                    action.set_sensitive(not self.busy and self.connected and recent); links.append(action)
                card.append(links); panel.append(card)
            if report["total_cases"]>len(cases): panel.append(label("Additional findings omitted from this bounded view. Review HarborGuard.","muted",True))
        else:
            panel.append(label("Run an analysis to see prioritized findings and recovery options.","muted",True))
        if self.smoke or self.store.trusted(p):
            self.render_recovery_journal(panel,p)

    def scan_recovery(self):
        if not self.recovery_access(): return
        p=self.selected
        try: scope=self.tm_scope(p)
        except (OSError,HarborError) as exc: return self.alert("Recovery unavailable",exc)
        self.recovery_report=None
        self.recovery_note="Analyzing server and opt-in configuration tracking…"
        self.render_recovery()
        def fn(runner,_sudo):
            live=parse_scan(runner(scan_command(True),None,40,False),True)
            states={}; note=""
            if not self.pro or self.closed: return None,{},"Pro or app session ended."
            try:
                doc=load_archive(self.store.root,p.id,scope)
                if doc["tracked"]:
                    states=check_drift(doc,parse_capture(runner(capture_command(doc["tracked"]),None,35,False),doc["tracked"]))
                else: note="No configuration files tracked yet. Use Time Machine to add optional baselines."
            except (HarborError,OSError):
                note="Configuration check unavailable; no file contents or new recovery points were saved."
            return live,states,note
        def done(value):
            if self.selected!=p or not self.pro: return
            live,states,note=value
            if live is None: self.recovery_note=note; self.render_recovery(); return
            self.guard_report=live
            self.save_guard_observation(p,live)
            try: history=load_history(self.store.root,p.id)["events"]
            except HarborError: history=[]; note+=" Change history unavailable."
            self.recovery_report=analyze(live,history,states)
            self.tm_drift=states
            self.recovery_note=note
            self.render_guard(); self.render_time_machine(); self.render_recovery()
            self.management_done("Intelligent Recovery analysis completed • no server changes")
        def failed(_error):
            self.recovery_report=None
            self.recovery_note="Analysis did not complete. Reconnect and try again; no corrective action sent."
            self.render_recovery()
        self.run_management(fn,done,failed,pro=True)

    def review_recovery(self,case):
        if not self.recovery_access() or not self.recovery_report: return
        p=self.selected; report=self.recovery_report
        if not 0<=int(time.time())-report["time"]<=MAX_AGE:
            return self.alert("Analysis expired","Analyze again before reviewing a recovery.")
        if not case.get("command") or case not in report["cases"]: return
        self.confirm("Recover "+case["name"]+"?",
                     "Confirm this one remote command:\n\n"+case["command"]+
                     "\n\nThe app will first recheck filesystem pressure and the exact target state. This may temporarily interrupt dependent applications. No sudo, automatic retry or automatic rollback. A follow-up scan checks the result, not continued health.",
                     lambda:self.run_recovery(p,report,case),"Run reviewed action",True)

    def run_recovery(self,p,report,case):
        if self.selected!=p or self.recovery_report is not report or not self.recovery_access(): return
        try: scope=self.tm_scope(p)
        except (HarborError,OSError) as exc: return self.alert("Recovery unavailable",exc)
        def fn(runner,_sudo):
            return execute(self.store.root,p.id,scope,case,report["time"],runner,
                           lambda:self.pro and not self.closed and self.selected==p)
        def done(row):
            if self.selected!=p or not self.pro: return
            self.recovery_report=None
            self.recovery_note=row["status"].capitalize()+" • "+row["detail"]
            self.render_recovery()
            self.management_done("Recovery result recorded • analyze again to check all services")
        def failed(error):
            self.recovery_report=None
            self.recovery_note="Recovery not confirmed. "+str(error)[:400]
            self.render_recovery()
        self.run_management(fn,done,failed,pro=True)

    def render_recovery_journal(self,panel,p):
        card=box(css="card",spacing=5)
        card.append(label("Recovery journal","section"))
        try: doc=load_journal(self.store.root,p.id,self.tm_scope(p))
        except (HarborError,OSError) as exc:
            card.append(label(str(exc),"warning",True)); panel.append(card); return
        runs=doc["runs"]
        if not runs: card.append(label("No reviewed recovery actions yet.","muted",True))
        for row in reversed(runs[-20:]):
            stamp=datetime.datetime.fromtimestamp(row["time"]).strftime("%b %d %H:%M")
            card.append(label(stamp+" • "+row["name"]+" • "+row["status"],"section",True))
            card.append(label(row["detail"],"muted",True))
        if runs:
            card.append(button("Copy journal",lambda:self.copy_recovery_journal(p)))
            if any(r["status"] in ("prepared","action dispatched","outcome unknown") for r in runs):
                card.append(button("Acknowledge manual review",lambda:self.ack_recovery(p)))
            card.append(button("Clear journal",lambda:self.clear_recovery_journal(p)))
        panel.append(card)

    def copy_recovery_journal(self,p):
        if not self.pro or self.selected!=p or not self.profile_allowed(p): return
        try:
            rows=load_journal(self.store.root,p.id,self.tm_scope(p))["runs"]
            self.get_clipboard().set("\n".join(f"{datetime.datetime.fromtimestamp(r['time']).isoformat()} | {r['name']} | {r['status']} | {r['detail']}" for r in rows))
        except (HarborError,OSError,ValueError) as exc: self.alert("Journal unavailable",exc)

    def ack_recovery(self,p):
        def confirmed():
            if self.selected!=p or not self.recovery_access(): return
            try: acknowledge_uncertain(self.store.root,p.id,self.tm_scope(p),pro=self.pro)
            except (HarborError,OSError) as exc: return self.alert("Journal unavailable",exc)
            self.render_recovery()
        self.confirm("Acknowledge uncertain outcome?","Only acknowledge after inspecting the target on the server. This does not mark it recovered or run another command.",confirmed,"Acknowledge")

    def clear_recovery_journal(self,p):
        def confirmed():
            if self.selected!=p or not self.pro or self.busy or self.auth_prompt: return
            try:
                doc=load_journal(self.store.root,p.id,self.tm_scope(p))
                if any(r["status"] in ("prepared","action dispatched","outcome unknown") for r in doc["runs"]):
                    return self.alert("Review required","Acknowledge uncertain actions after checking the server first.")
                journal_path(self.store.root,p.id).unlink(missing_ok=True)
            except (HarborError,OSError) as exc: return self.alert("Journal unavailable",exc)
            self.render_recovery()
        self.confirm("Clear recovery journal?","This removes local action history only. Copy it first if you need a record.",confirmed,"Clear",True)
