"""Pro assistant: local diagnostics first, optional reviewed local-model answer."""
import datetime
from gi.repository import Gtk, GLib
from .core import HarborError, sudo_needs_password
from .harborguard import scan_command, parse_scan, section, docker_admin_command
from .assistant import (diagnose, fresh, make_prompt, list_models, ask, SYSTEM,
                        FOCUSES, MAX_QUESTION, MAX_LOG, MAX_FOLLOWUP,
                        log_probe, inspect_log, attach_log, MAX_LOG_CHECKS)
from .widgets import box, label, button, clear, scroll

class AssistantMixin:
    def reset_assistant(self):
        self.assistant_report=None
        self.assistant_raw=None
        self.assistant_scope=None
        self.assistant_models={}
        self.assistant_model=""
        self.assistant_focus=FOCUSES[0]
        self.assistant_question=""
        self.assistant_logs=""
        self.assistant_cloud=False
        self.assistant_preview=None
        self.assistant_answer=""
        self.assistant_followup=False
        self.assistant_note=""
        self.render_assistant()

    def assistant_access(self):
        return self.management_guard(pro=True)

    def assistant_active(self,p,scope):
        if self.closed or not self.pro or self.selected!=p or not self.profile_allowed(p): return False
        try: return self.tm_scope(p)==scope
        except (OSError,HarborError): return False

    def assistant_current(self):
        return self.assistant_report is not None and fresh(self.assistant_report) and (
            self.smoke or (self.connected and self.assistant_active(self.selected,self.assistant_scope)))

    def assistant_text(self,card,text,height=140,editable=False,changed=None):
        view=Gtk.TextView(editable=editable,monospace=True,wrap_mode=Gtk.WrapMode.WORD_CHAR)
        view.set_cursor_visible(editable)
        buf=view.get_buffer(); buf.set_text(text)
        if changed:
            def update(b):
                start,end=b.get_bounds(); changed(b.get_text(start,end,True))
            buf.connect("changed",update)
        area=scroll(view); area.set_size_request(-1,height); area.set_vexpand(False)
        card.append(area)

    def render_assistant(self):
        # Rebuild once at idle, never during a clicked/notify focus transition.
        if getattr(self,"assistant_render_pending",False) or self.closed: return
        self.assistant_render_pending=True
        def render():
            self.assistant_render_pending=False
            if not self.closed: self.render_assistant_now()
            return False
        GLib.idle_add(render)

    def render_assistant_now(self):
        panel=self.assistant_page; clear(panel)
        panel.append(label("Server Assistant","heading"))
        if not self.pro:
            card=box(css="card",spacing=8)
            card.append(label("Server Assistant • Pro","section"))
            card.append(label("Explain health findings, investigate errors, and get optional local-model recommendations without giving a model control of your server.", "muted", True))
            card.append(button("View Pro",self.open_billing,"suggested-action")); panel.append(card); return
        p=self.selected
        if not p or not self.profile_allowed(p):
            panel.append(label("Select a server to analyze.","muted",True)); return
        idle=not self.busy and not self.auth_prompt
        ready=self.connected and idle
        panel.append(label("Read-only diagnosis, related findings and optional local AI. Review recommendations before acting.", "muted",True))
        row=box(False,6)
        scan=button("Analyze server",self.scan_assistant,"suggested-action"); scan.set_sensitive(ready); row.append(scan)
        if not self.connected: row.append(button("Connect",self.refresh))
        clear_btn=button("Clear session",self.clear_assistant); clear_btn.set_sensitive(idle); row.append(clear_btn)
        panel.append(row)
        if self.assistant_note: panel.append(label(self.assistant_note,"muted",True))
        report=self.assistant_report
        if not report:
            panel.append(label("Collect CPU, memory, filesystem, service and container status to get started.","muted",True)); return
        card=box(css="card",spacing=6)
        card.append(label("Diagnostic summary","section"))
        facts=report["facts"]; metrics=facts["metrics"]
        stamp=datetime.datetime.fromtimestamp(report["time"]).strftime("%H:%M:%S")
        card.append(label("Scanned "+stamp+" • "+str(facts["findings_total"])+" findings","muted",True))
        coverage=facts["coverage"]
        incomplete=[name+" ("+status+")" for name,status in coverage.items() if status!="ok"]
        if incomplete: card.append(label("Incomplete checks: "+", ".join(incomplete)+". Normal SSH access only; review the relevant inventory tab if authorized access is needed.","warning",True))
        if metrics:
            values=[f"{key.removesuffix('_percent').upper()}: {metrics[key]}%" for key in ("cpu_percent","memory_percent") if key in metrics]
            if values: card.append(label("  •  ".join(values),wrap=True))
            card.append(label(f"{metrics.get('filesystems_checked',0)} filesystems checked"+(f" • Root {metrics['root_percent']}% used" if "root_percent" in metrics else ""),wrap=True))
            if "root_available_gib" in metrics: card.append(label(f"Root space available: {metrics['root_available_gib']} GiB","muted",True))
            if "load_1_5_15" in metrics: card.append(label("Load (1 / 5 / 15 min): "+" / ".join(str(v) for v in metrics["load_1_5_15"]),"muted",True))
        for key,title in (("services","Services"),("containers","Containers")):
            if facts[key]: card.append(label(f"{title}: {facts[key]['total']} checked, {facts[key].get('failed',facts[key].get('issues',0))} flagged",wrap=True))
        if not report["findings"]: card.append(label("No threshold or failure findings in completed checks. This does not establish overall health.", "good" if not incomplete else "muted",True))
        if not self.assistant_current(): card.append(label("Snapshot expired or host changed. Analyze again before requesting model advice.","warning",True))
        if coverage.get("docker")=="inaccessible":
            retry=button("Authorize Docker inventory retry",self.authorize_assistant_docker)
            retry.set_sensitive(ready and self.assistant_current() and self.assistant_raw is not None); card.append(retry)
        if facts["containers"].get("access")=="sudo":
            card.append(label("Docker inventory: authorized read-only access.","muted",True))
        panel.append(card)
        if facts.get("hypotheses"):
            related=box(css="card",spacing=6)
            related.append(label("Related evidence & possible causes","section"))
            for h in facts["hypotheses"]:
                related.append(label(h["id"]+" • "+h["priority"].capitalize()+" • "+", ".join(h["evidence_ids"]), "warning",True))
                related.append(label(h["possible_cause"],wrap=True))
                related.append(label(h["next_check"],"muted",True))
            panel.append(related)
        if self.assistant_answer and not self.assistant_preview:
            answer=box(css="card",spacing=8)
            answer.append(label("AI answer • review, not verified","section"))
            answer.append(label(self.assistant_answer,wrap=True,selectable=True))
            answer.append(button("Copy answer",self.copy_assistant_answer))
            answer.append(button("Open Intelligent Recovery",lambda:self.stack.set_visible_child_name("recovery")))
            panel.append(answer)
        findings_box=box(spacing=6)
        for finding in report["findings"]:
            item=box(css="card",spacing=5)
            item.append(label(f"{finding['alias']} • {finding['level'].capitalize()} • {finding['name']}","warning",True))
            item.append(label(finding["evidence"],wrap=True))
            item.append(label(finding["advice"],"muted",True))
            page={"metrics":"overview","storage":"overview","services":"services","containers":"containers"}[finding["kind"]]
            item.append(button("Review "+page.capitalize(),lambda dest=page:self.stack.set_visible_child_name(dest)))
            if finding["kind"] in ("services","containers") and finding.get("target"):
                inspected=report.get("logs",{}).get(finding["alias"])
                inspect=button("Inspect recent logs",lambda alias=finding["alias"]:self.review_assistant_log(alias))
                inspect.set_sensitive(ready and self.assistant_current() and (inspected is not None or len(report.get("logs",{}))<MAX_LOG_CHECKS))
                item.append(inspect)
                if inspected:
                    item.append(label("Log check: "+inspected["status"]+f" • {inspected['lines']} sampled lines","muted",True))
                    if inspected["signals"]:
                        item.append(label("Keyword signals (not confirmed causes): "+", ".join(k.replace("_"," ")+f" ({v})" for k,v in inspected["signals"].items()),"warning",True))
                    if inspected["excerpt"]:
                        expansion=Gtk.Expander(label="View local log excerpt")
                        local=box(spacing=4)
                        local.append(label("May still contain confidential data. Not submitted automatically.", "muted",True))
                        self.assistant_text(local,inspected["excerpt"],150)
                        expansion.set_child(local); item.append(expansion)
                    elif inspected["status"]=="unavailable":
                        item.append(label("Log access unavailable. Check the relevant inventory tab or SSH account permissions.","muted",True))
            findings_box.append(item)
        if report["findings"]:
            details=Gtk.Expander(label=f"Findings & target aliases ({len(report['findings'])})")
            details.set_child(findings_box); details.set_expanded(len(report["findings"])<=4 or bool(report.get("logs")))
            panel.append(details)
        if facts["findings_omitted"]: panel.append(label(f"{facts['findings_omitted']} additional findings omitted; use HarborGuard for a fuller review.","muted",True))
        card=box(css="card",spacing=8); panel.append(card)
        card.append(label("Ask the assistant","section"))
        card.append(label("Uses Ollama on this computer (127.0.0.1:11434). No hosted AI endpoint or API key. The local Ollama service must be trusted and its cloud features disabled; ServerHarbor cannot verify that service's network behavior.","muted",True))
        if self.assistant_preview:
            model,digest,prompt=self.assistant_preview
            card.append(label("Review exactly what will be sent","section"))
            card.append(label("Model: "+model,wrap=True))
            card.append(label("System instruction", "muted"))
            self.assistant_text(card,SYSTEM,110)
            card.append(label("Reviewed evidence and question (target names mapped to F01, F02, etc.)","muted",True))
            self.assistant_text(card,prompt,230)
            card.append(label("Only the displayed instruction and reviewed prompt are submitted. Redaction is best-effort; remove all confidential text before sending. The model may give incorrect advice.","warning",True))
            buttons=box(False,6)
            send=button("Send reviewed prompt",self.send_assistant,"suggested-action")
            send.set_sensitive(ready and self.assistant_current() and self.assistant_cloud)
            buttons.append(send); buttons.append(button("Edit / cancel",self.edit_assistant_preview))
            card.append(buttons)
        else:
            detect=button("Find installed local models",self.detect_assistant_models)
            detect.set_sensitive(ready and self.assistant_current()); card.append(detect)
            if self.assistant_models:
                choices=list(self.assistant_models)
                selector=Gtk.DropDown.new_from_strings(choices)
                if self.assistant_model not in choices: self.assistant_model=choices[0]
                selector.set_selected(choices.index(self.assistant_model))
                selector.connect("notify::selected",lambda obj,_ps:setattr(self,"assistant_model",choices[obj.get_selected()]) if obj.get_selected()<len(choices) else None)
                card.append(selector)
                focus=Gtk.DropDown.new_from_strings(list(FOCUSES))
                focus.set_selected(FOCUSES.index(self.assistant_focus))
                focus.connect("notify::selected",lambda obj,_ps:setattr(self,"assistant_focus",FOCUSES[obj.get_selected()]) if obj.get_selected()<len(FOCUSES) else None)
                card.append(label("Diagnostic topic","muted")); card.append(focus)
                question=Gtk.Entry(placeholder_text="Optional question about the findings",max_length=MAX_QUESTION)
                question.set_text(self.assistant_question)
                question.connect("changed",lambda e:setattr(self,"assistant_question",e.get_text()))
                card.append(question)
                if self.assistant_answer:
                    followup=Gtk.CheckButton(label="Include a short excerpt of the previous AI answer")
                    followup.set_active(self.assistant_followup)
                    followup.connect("toggled",lambda check:setattr(self,"assistant_followup",check.get_active()))
                    card.append(followup)
                expander=Gtk.Expander(label="Add a selected log excerpt (optional)")
                entry=box(spacing=5)
                entry.append(label(f"Paste up to {MAX_LOG} characters from Services, Containers or Terminal. Never paste passwords, tokens, private keys or confidential logs.","muted",True))
                self.assistant_text(entry,self.assistant_logs,110,True,lambda text:setattr(self,"assistant_logs",text))
                expander.set_child(entry); expander.set_expanded(bool(self.assistant_logs)); card.append(expander)
                confirm=Gtk.CheckButton(label="I disabled Ollama cloud features and trust this local service.")
                confirm.set_active(self.assistant_cloud); card.append(confirm)
                preview_btn=button("Preview prompt",self.preview_assistant,"suggested-action")
                def sync(check):
                    self.assistant_cloud=check.get_active()
                    preview_btn.set_sensitive(ready and self.assistant_current() and self.assistant_cloud)
                confirm.connect("toggled",sync); sync(confirm)
                card.append(preview_btn)
            else:
                card.append(label("Start Ollama with an installed local model. Disable cloud in the Ollama service (OLLAMA_NO_CLOUD=1) and restart it, then find models. Basic diagnostics do not require AI.","muted",True))

    def clear_assistant(self):
        if not self.pro or self.busy or self.auth_prompt: return
        self.reset_assistant()

    def scan_assistant(self):
        if not self.assistant_access(): return
        p=self.selected
        try: scope=self.tm_scope(p)
        except (HarborError,OSError): return self.alert("Assistant unavailable","Verify the server host key first.")
        self.assistant_report=None; self.assistant_raw=None; self.assistant_scope=None
        self.assistant_preview=None; self.assistant_answer=""; self.assistant_followup=False
        self.assistant_note="Collecting read-only diagnostic evidence…"; self.render_assistant()
        def run(runner,_sudo):
            if not self.assistant_active(p,scope): raise HarborError("Assistant session ended.")
            return parse_scan(runner(scan_command(False),None,35,False),False)
        def done(raw):
            if not self.assistant_active(p,scope): self.reset_assistant(); return
            self.assistant_raw=raw; self.assistant_report=diagnose(raw); self.assistant_scope=scope
            self.assistant_note="Local analysis complete; no server changes or model requests."
            self.render_assistant(); self.management_done(self.assistant_note)
        def failed(_error):
            if not self.assistant_active(p,scope): self.reset_assistant(); return
            self.assistant_note="Diagnostic scan did not finish. Reconnect and try again."
            self.render_assistant()
        self.run_management(run,done,failed,pro=True)

    def assistant_local_job(self,p,scope,operation,completed):
        # Local HTTP errors must not be misreported as SSH disconnections.
        def run():
            if not self.assistant_active(p,scope): return False,"Assistant session ended."
            try: return True,operation()
            except HarborError as exc: return False,str(exc)
            except Exception: return False,"Local model operation failed."
        def done(pair):
            if not self.assistant_active(p,scope): self.reset_assistant(); return
            ok,value=pair
            if ok: completed(value)
            else: self.assistant_note=value
            self.render_assistant(); self.management_done(self.assistant_note)
        self.work(run,done)
        self.bottom.set_text("Contacting Ollama on this computer…")

    def detect_assistant_models(self):
        if not self.assistant_access() or not self.assistant_current(): return
        p=self.selected; scope=self.assistant_scope
        self.assistant_models={}; self.assistant_model=""; self.assistant_preview=None
        self.assistant_note="Checking the local Ollama model list…"; self.render_assistant()
        def done(models):
            self.assistant_models=models; self.assistant_model=next(iter(models),"")
            self.assistant_note=f"{len(models)} eligible local models found." if models else "No eligible local GGUF models found. Download a local chat model in Ollama."
        self.assistant_local_job(p,scope,list_models,done)

    def preview_assistant(self):
        if not self.assistant_access() or not self.assistant_current() or not self.assistant_cloud: return
        model=self.assistant_model
        if model not in self.assistant_models: return
        previous=self.assistant_answer[:MAX_FOLLOWUP] if self.assistant_followup else ""
        try: prompt=make_prompt(self.assistant_report,self.assistant_focus,self.assistant_question,self.assistant_logs,previous=previous)
        except HarborError as exc: return self.alert("Prompt unavailable",exc)
        self.assistant_preview=(model,self.assistant_models[model],prompt)
        self.assistant_note="Review the full prompt before sending."
        self.render_assistant()

    def edit_assistant_preview(self):
        if not self.pro or self.busy: return
        self.assistant_preview=None; self.assistant_note=""
        self.render_assistant()

    def send_assistant(self):
        if not self.assistant_access() or not self.assistant_current() or not self.assistant_cloud or not self.assistant_preview: return
        p=self.selected; scope=self.assistant_scope
        model,digest,prompt=self.assistant_preview
        report=self.assistant_report
        self.assistant_preview=None; self.assistant_answer=""
        self.assistant_logs=""; self.assistant_question=""; self.assistant_followup=False
        self.assistant_note="Waiting for the local model…"
        self.render_assistant()
        def active(): return self.assistant_active(p,scope) and self.connected
        def run():
            if not fresh(report): raise HarborError("Snapshot expired; analyze again before sending.")
            return ask(model,digest,prompt,active,cloud_disabled_confirmed=True)
        def done(answer):
            self.assistant_answer=answer; self.assistant_note="Model response received. Verify its recommendations before acting."
        self.assistant_local_job(p,scope,run,done)

    def authorize_assistant_docker(self):
        if not self.assistant_access() or not self.assistant_current() or not self.assistant_raw: return
        p=self.selected; scope=self.assistant_scope; report=self.assistant_report
        if report["facts"]["coverage"]["docker"]!="inaccessible": return
        self.confirm("Authorize read-only Docker inventory?",
                     "Use your existing server sudo authorization to list Docker containers. No permissions or containers are changed. The sudo password stays in session memory.",
                     lambda:self.request_admin_password(p,lambda:self.retry_assistant_docker(p,scope,report),allow_passwordless=True),
                     "Authorize")

    def retry_assistant_docker(self,p,scope,report):
        if not self.assistant_access() or not self.assistant_current() or self.assistant_report is not report or not self.assistant_active(p,scope): return
        pw=self.sudo_passwords.get(p.id)
        self.assistant_note="Checking Docker with authorized read-only access…"; self.render_assistant()
        def done(result):
            if not self.assistant_active(p,scope) or self.assistant_report is not report: return
            if sudo_needs_password(result): self.sudo_passwords.pop(p.id,None)
            docker=section("docker",result[0],result[1],scope="sudo")
            if docker["status"]!="ok":
                self.assistant_note="Authorized Docker inventory was incomplete; previous evidence preserved."
            elif not fresh(report):
                self.assistant_note="Snapshot expired during retry. Analyze again."
            else:
                self.assistant_raw=dict(self.assistant_raw,docker=docker)
                # Keep the original snapshot age, not a fresh timestamp for old metrics.
                self.assistant_report=diagnose(self.assistant_raw,report["time"])
                self.assistant_preview=None; self.assistant_answer=""; self.assistant_followup=False
                self.assistant_note="Docker inventory added. Review the updated evidence and aliases."
            self.render_assistant(); self.management_done(self.assistant_note)
        def failed(_error):
            self.assistant_note="Authorized inventory did not complete."; self.render_assistant()
        self.fetch(docker_admin_command(pw is not None),done,on_error=failed,sudo_password=pw)

    def review_assistant_log(self,alias):
        if not self.assistant_access() or not self.assistant_current(): return
        p=self.selected; scope=self.assistant_scope; report=self.assistant_report
        finding=next((r for r in report["findings"] if r["alias"]==alias),None)
        try: cmd=log_probe(finding)
        except HarborError as exc: return self.alert("Log check unavailable",exc)
        if alias not in report["logs"] and len(report["logs"])>=MAX_LOG_CHECKS: return
        self.confirm("Inspect selected recent logs?",
                     f"{alias} • {finding['name']}\nRead up to 80 recent lines from the last 24 hours, capped at 8 KiB, using normal access. Raw excerpts stay in app memory. Only fixed keyword counts enter the optional model prompt; review any manually pasted text.",
                     lambda:self.collect_assistant_log(p,scope,report,alias,cmd),"Inspect logs")

    def collect_assistant_log(self,p,scope,report,alias,cmd):
        if not self.assistant_access() or not self.assistant_current() or not self.assistant_active(p,scope) or self.assistant_report is not report: return
        self.assistant_note="Inspecting selected recent logs…"; self.render_assistant()
        def done(result):
            if not self.assistant_active(p,scope) or self.assistant_report is not report: return
            if not fresh(report):
                self.assistant_note="Diagnostic snapshot expired during the log check. Analyze again."
            else:
                self.assistant_report=attach_log(report,alias,inspect_log(result))
                self.assistant_preview=None; self.assistant_answer=""; self.assistant_followup=False
                self.assistant_note="Log check complete. Only keyword signals enter the model evidence."
            self.render_assistant(); self.management_done(self.assistant_note)
        def failed(_error):
            self.assistant_note="Log check did not complete."; self.render_assistant()
        self.fetch(cmd,done,on_error=failed)

    def copy_assistant_answer(self):
        if self.pro and self.assistant_answer and self.assistant_current():
            self.get_clipboard().set(self.assistant_answer)
