"""Native dashboard renderer and non-destructive Pro layout editor."""
import copy
from gi.repository import Gtk, Gdk, GObject, GLib
from .core import HarborError, Snapshot, Disk
from .dashboard_model import (ACTIONS, HISTORY, KINDS, SOURCES, COLORS, GLOBAL_COLORS, PRESETS,
    MAX_CARDS, card, default_document, dashboard_for, save_dashboard, clear_override, has_override,
    packed_cards, metric, history_points, dashboard_css, color, gib, duplicate_card, move_card, drop_card)
from .widgets import box, label, button, clear, scroll

COLOR_LABELS={"background":"Background","surface":"Card background","foreground":"Text",
              "accent":"Accent / meters","border":"Border"}
def sample_snapshot():
    return Snapshot("Example server","Linux","6.x",24.5,38.2,3204448,8388608,540000,"0.42  0.32  0.24",
                    (Disk("/dev/sda1",104857600,34000000,70857600,32,"/"),
                     Disk("/dev/sdb1",209715200,80000000,129715200,38,"/data")))
def section(text): return label(text,"section")
def secondary(text): return label(text,"sh-secondary",True)
def line(parent,name,w):
    row=box(False,8); l=label(name,wrap=True); l.set_hexpand(True); row.append(l); row.append(w); parent.append(row); return w
def dropdown(parent,name,options,current,changed):
    keys=list(options); titles=[options[k] for k in keys]
    w=Gtk.DropDown.new_from_strings(titles); w.set_selected(keys.index(current))
    line(parent,name,w)
    w.connect("notify::selected",lambda a,*_:changed(keys[a.get_selected()]) if a.get_selected()<len(keys) else None)
    return w
def check(parent,name,value,changed):
    w=Gtk.CheckButton(label=name,active=value); parent.append(w)
    w.connect("toggled",lambda a:changed(a.get_active())); return w
def number(parent,name,value,lo,hi,changed):
    w=Gtk.SpinButton.new_with_range(lo,hi,1); w.set_value(value); line(parent,name,w)
    w.connect("value-changed",lambda a:changed(a.get_value_as_int()))
def entry(parent,name,value,limit,changed):
    parent.append(label(name)); w=Gtk.Entry(text=value,max_length=limit); parent.append(w)
    w.connect("changed",lambda a:changed(a.get_text())); return w
def color_picker(parent,name,value,changed):
    # Native picker plus an explicit return to theme/inherited color.
    row=box(False,6); title=label(name,wrap=True); title.set_hexpand(True); row.append(title)
    w=Gtk.ColorButton(); rgba=Gdk.RGBA(); rgba.parse(value or "#808080"); w.set_rgba(rgba)
    w.set_use_alpha(False); row.append(w)
    reset=button("Theme" if not value else "Reset",lambda:reset_color()); row.append(reset); parent.append(row)
    def set_color(*_):
        rgb=w.get_rgba(); v="#%02x%02x%02x"%(round(rgb.red*255),round(rgb.green*255),round(rgb.blue*255))
        reset.set_label("Reset"); changed(v)
    def reset_color():
        rgba=Gdk.RGBA(); rgba.parse("#808080"); w.set_rgba(rgba); reset.set_label("Theme"); changed("")
    w.connect("color-set",set_color)
def meter(fraction):
    return Gtk.ProgressBar(fraction=max(0,min(1,fraction)))
def connect_drag(widget,identifier,drop,handle=None):
    source=Gtk.DragSource(actions=Gdk.DragAction.MOVE)
    source.connect("prepare",lambda *_:Gdk.ContentProvider.new_for_value(GObject.Value(GObject.TYPE_STRING,identifier)))
    source.set_propagation_phase(Gtk.PropagationPhase.CAPTURE)
    (handle if handle is not None else widget).add_controller(source)
    target=Gtk.DropTarget.new(GObject.TYPE_STRING,Gdk.DragAction.MOVE)
    target.connect("drop",lambda _t,value,_x,_y:drop(value,identifier))
    widget.add_controller(target)

class DashboardMixin:
    def release_dashboard_css(self,scope):
        providers=getattr(self,"_dashboard_providers",{})
        old=providers.pop(scope,None)
        if old:
            Gtk.StyleContext.remove_provider_for_display(self.get_display(),old)
    def apply_dashboard_css(self,scope,d,container):
        self.release_dashboard_css(scope)
        if not hasattr(self,"_dashboard_providers"): self._dashboard_providers={}
        p=Gtk.CssProvider(); p.load_from_data(dashboard_css(d,scope).encode())
        Gtk.StyleContext.add_provider_for_display(self.get_display(),p,Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION+1)
        self._dashboard_providers[scope]=p; container.add_css_class(scope)
    def render_dashboard(self,container,s,d,preview=False,select=None,drop=None):
        scope="sh-dashboard-preview" if preview else "sh-dashboard-live"
        self.apply_dashboard_css(scope,d,container)
        panel=box(spacing=d["gap"]); container.append(panel)
        if d["show_header"] or d["show_refresh"]:
            info=box(False,12); panel.append(info)
            if d["show_header"]:
                osinfo=box(spacing=4); osinfo.set_hexpand(True); info.append(osinfo)
                osinfo.append(label(s.host if s else "Server information","heading",True))
                osinfo.append(secondary(f"{s.os}  •  Kernel {s.kernel}" if s else "Waiting for connection"))
            if d["show_refresh"]:
                autos=box(False,8); autos.set_valign(Gtk.Align.CENTER); autos.append(secondary("30s refresh"))
                sw=Gtk.Switch(active=self.auto); autos.append(sw); info.append(autos)
                if preview: sw.set_sensitive(False)
                else: sw.connect("notify::active",lambda w,*_:setattr(self,"auto",w.get_active())); self.auto_switch=sw
        grid=Gtk.Grid(column_spacing=d["gap"],row_spacing=d["gap"],column_homogeneous=True); grid.set_hexpand(True)
        panel.append(grid)
        # Zero-height expanding placeholders preserve the configured column widths even on sparse rows.
        for i in range(d["columns"]):
            placeholder=Gtk.Box(); placeholder.set_hexpand(True); grid.attach(placeholder,i,0,1,1)
        rows=[]
        if any(c["kind"]=="history" and not c["hidden"] for c in d["cards"]):
            if preview and self.snapshot is None:
                rows=[dict(cpu=v,memory=32+v/5,disk=32) for v in (18,24,19,37,28,24.5)]
            elif self.selected:
                try: rows=self.store.history(self.selected)
                except HarborError: pass
        count=0
        for c,x,y,span in packed_cards(d):
            count+=1
            widget=box(spacing=8); widget.add_css_class("sh-card-"+c["id"]); widget.set_hexpand(True); widget.set_valign(Gtk.Align.FILL)
            widget.set_size_request(-1,{"compact":64,"normal":110,"tall":185}[c["height"]])
            if preview:
                handle=button("↕  "+(c["title"] or KINDS[c["kind"]]),lambda k=c["id"]:select(k) if select else None)
                handle.set_tooltip_text("Click to edit; drag to reorder"); widget.append(handle)
                if drop: connect_drag(widget,c["id"],drop,handle)
            if c["show_title"]: widget.append(label(c["title"],"section",True))
            self.render_dashboard_card(widget,c,s,rows,preview)
            grid.attach(widget,x,y+1,span,1)
        if not count: panel.append(secondary("No visible cards. Add or show cards in Edit dashboard." if self.pro or preview else "No data available."))
    def render_dashboard_card(self,w,c,s,rows,preview):
        kind=c["kind"]
        if kind=="metric":
            value,detail,fraction=metric(c,s); w.append(label(value,"sh-value",True))
            if c["show_detail"]: w.append(secondary(detail))
            if c["show_bar"] and fraction is not None: w.append(meter(fraction))
        elif kind=="note":
            w.append(label(c["note"] or "Write a note in Edit dashboard.",wrap=True,selectable=not preview))
        elif kind in ("action","shortcuts"):
            targets=[c["source"]] if kind=="action" else ["services","containers","files","updates"]
            for page in targets:
                b=button(ACTIONS[page],lambda p=page:self.stack.set_visible_child_name(p) if not preview else None)
                b.set_sensitive(not preview); w.append(b)
            if kind=="action" and c["show_detail"] and c["note"]: w.append(secondary(c["note"]))
        elif kind=="history":
            points=history_points(rows,c["source"])
            if not points: w.append(secondary("No history samples yet. Refresh Overview to collect data.")); return
            w.append(label(f"{points[-1]:.1f}%","sh-value"))
            if c["show_detail"]: w.append(secondary(f"Last {len(points)} available samples"))
            if c["show_bar"]:
                chart=box(False,3); chart.set_size_request(-1,62); chart.set_homogeneous(True); w.append(chart)
                for v in points:
                    bar=Gtk.Box(); bar.add_css_class("sh-history-bar"); bar.set_hexpand(True); bar.set_valign(Gtk.Align.END)
                    bar.set_size_request(-1,max(2,round(v*.6))); chart.append(bar)
        elif kind=="filesystems":
            if not s or not s.disks: w.append(secondary("No eligible filesystems returned.")); return
            for i,disk in enumerate(s.disks):
                if i: w.append(Gtk.Separator())
                w.append(label(disk.mount,"section",True))
                w.append(label(f"{disk.percent}%  •  {gib(disk.available_kib)} free",wrap=True))
                if c["show_detail"]: w.append(secondary(f"{disk.device} • {gib(disk.used_kib)} / {gib(disk.total_kib)}"))
                if c["show_bar"]: w.append(meter(disk.percent/100))
    def customize_dashboard(self):
        if not self.pro: return self.open_billing()
        if self.busy or self.auth_prompt: return
        if getattr(self,"dashboard_editor",None): self.dashboard_editor.present(); return
        self.dashboard_editor=DashboardEditor(self)
        self.dashboard_editor.present()
    def close_dashboard_editor(self):
        editor=getattr(self,"dashboard_editor",None)
        if editor: editor.close()
    def on_dashboard_saved(self):
        if self.snapshot: self.render_snapshot(self.snapshot)
        else: self.render_empty()

class DashboardEditor(Gtk.Window):
    def __init__(self,host):
        super().__init__(transient_for=host,modal=True,title="Edit dashboard")
        self.host=host; self.profile_id=host.selected.id if host.selected else None
        self.scope=self.profile_id if has_override(host.store.root,self.profile_id) else None
        self.state=dashboard_for(host.store.root,True,self.scope)
        self.selected_id=self.state["cards"][0]["id"] if self.state["cards"] else None
        self.pending=0; self.closed=False
        self.set_default_size(1120,780); self.set_size_request(820,560)
        head=Gtk.HeaderBar(); self.set_titlebar(head)
        head.pack_start(button("Cancel",self.close))
        head.pack_end(button("Save layout",self.save,"suggested-action"))
        root=box(spacing=8); self.set_child(root)
        top=box(False,10); top.set_margin_start(12); top.set_margin_end(12); root.append(top)
        self.scope_button=Gtk.DropDown.new_from_strings(["All servers (shared)","This server only"] if self.profile_id else ["All servers (shared)"])
        self.scope_button.set_selected(1 if self.scope else 0)
        top.append(label("Save to")); top.append(self.scope_button); self.scope_button.connect("notify::selected",self.change_scope)
        top.append(button("Use shared layout",self.revert_shared)) if self.profile_id else None
        top.append(button("Reset draft",self.reset))
        self.status=label("",wrap=True); self.status.set_margin_start(12); root.append(self.status)
        pane=Gtk.Paned(orientation=Gtk.Orientation.HORIZONTAL); pane.set_position(340); pane.set_vexpand(True); root.append(pane)
        self.controls=box(spacing=10); self.controls.set_margin_start(12); self.controls.set_margin_end(12); self.controls.set_margin_bottom(12)
        pane.set_start_child(scroll(self.controls)); pane.set_shrink_start_child(False)
        # Separate preview container so the styling cannot affect the controls.
        right=box(spacing=6); right.set_margin_end(12); right.set_margin_bottom(12)
        right.append(section("Live preview" if host.snapshot else "Sample preview"))
        right.append(secondary("Drag cards onto another card to reorder. Sample values are not server readings." if host.snapshot is None else "Drag cards onto another card to reorder. Changes are not saved yet."))
        sc=Gtk.ScrolledWindow(hscrollbar_policy=Gtk.PolicyType.AUTOMATIC,vscrollbar_policy=Gtk.PolicyType.AUTOMATIC,vexpand=True,hexpand=True)
        self.preview=box(spacing=0); self.preview.set_vexpand(True); self.preview.set_hexpand(True); sc.set_child(self.preview); right.append(sc)
        pane.set_end_child(right); pane.set_resize_start_child(False)
        self.connect("close-request",self.finish)
        self.draw_controls(); self.draw_preview()
    def finish(self,*_):
        self.closed=True
        if self.pending: GLib.source_remove(self.pending); self.pending=0
        self.host.release_dashboard_css("sh-dashboard-preview")
        self.host.dashboard_editor=None
        return False
    def change_scope(self,*_):
        self.scope=self.profile_id if self.scope_button.get_selected()==1 else None
        self.inherit=False
        self.status.set_text("Save applies the current draft to the selected scope.")
    def revert_shared(self):
        # Stage inheritance; nothing on disk changes before Save.
        if not self.profile_id: return
        self.scope_button.set_selected(1); self.scope=self.profile_id
        self.state=dashboard_for(self.host.store.root,True); self.inherit=True
        self.selected_id=self.state["cards"][0]["id"] if self.state["cards"] else None
        self.draw_controls(); self.draw_preview()
        self.status.set_text("Save will remove this server's override. Editing again creates a new override.")
    def reset(self):
        self.inherit=False; self.state=default_document(); self.selected_id="cpu"; self.draw_controls(); self.draw_preview()
        self.status.set_text("Default layout restored in draft only.")
    def change(self,obj,key,value):
        self.inherit=False; obj[key]=value
        if key in ("title","hidden") and obj.get("id") in getattr(self,"card_buttons",{}):
            self.card_buttons[obj["id"]].set_label(self.card_caption(obj))
        self.queue_preview()
    def queue_preview(self):
        if not self.pending and not self.closed: self.pending=GLib.idle_add(self.draw_preview)
    def draw_preview(self):
        self.pending=0
        if self.closed: return False
        clear(self.preview)
        try: self.host.render_dashboard(self.preview,self.host.snapshot or sample_snapshot(),self.state,True,self.select,self.drop)
        except (HarborError,ValueError) as exc: self.status.set_text(str(exc))
        return False
    def select(self,identifier):
        self.selected_id=identifier; self.draw_controls()
    def drop(self,source,target):
        if not drop_card(self.state,source,target): return False
        self.inherit=False; self.selected_id=source
        GLib.idle_add(self.rebuild_after_drop); return True
    def rebuild_after_drop(self):
        if not self.closed: self.draw_controls(); self.queue_preview()
        return False
    def card_caption(self,c):
        return ("● " if c["id"]==self.selected_id else "")+((c["title"] or KINDS[c["kind"]])[:32])+(" (hidden)" if c["hidden"] else "")
    def draw_controls(self):
        clear(self.controls); self.card_buttons={}
        global_settings=Gtk.Expander(label="Dashboard appearance",expanded=getattr(self,"appearance_expanded",False)); global_settings.connect("notify::expanded",lambda w,*_:setattr(self,"appearance_expanded",w.get_expanded())); g=box(spacing=7); global_settings.set_child(g); self.controls.append(global_settings)
        preset=Gtk.DropDown.new_from_strings(["Choose a theme…"]+list(PRESETS)); line(g,"Theme preset",preset)
        def apply_preset(w,*_):
            i=w.get_selected()
            if i and i<=len(PRESETS):
                p=PRESETS[list(PRESETS)[i-1]]; self.state["colors"]={k:p.get(k,"") for k in GLOBAL_COLORS}
                self.inherit=False; self.queue_preview(); GLib.idle_add(self.refresh_controls)
        preset.connect("notify::selected",apply_preset)
        for k,name,lo,hi in (("columns","Columns",1,4),("gap","Card spacing",0,32),("padding","Card padding",4,32),("radius","Corner radius",0,32)):
            number(g,name,self.state[k],lo,hi,lambda v,k=k:self.change(self.state,k,v))
        for k,name in (("show_header","Show server information"),("show_refresh","Show refresh switch")):
            check(g,name,self.state[k],lambda v,k=k:self.change(self.state,k,v))
        for k in GLOBAL_COLORS:
            color_picker(g,COLOR_LABELS[k],self.state["colors"][k],lambda v,k=k:self.change(self.state["colors"],k,v))
        self.controls.append(section("Cards"))
        add=box(False,6); self.controls.append(add)
        kind=Gtk.DropDown.new_from_strings(list(KINDS.values())); kind.set_hexpand(True); add.append(kind)
        b=button("Add",lambda:self.add_card(list(KINDS)[kind.get_selected()])); b.set_sensitive(len(self.state["cards"])<MAX_CARDS); add.append(b)
        cards=self.state["cards"]
        if not cards: self.controls.append(secondary("No cards. Choose a type and Add."))
        cardlist=box(spacing=3); cardscroll=scroll(cardlist); cardscroll.set_size_request(-1,min(240,max(44,len(cards)*40))); cardscroll.set_vexpand(False); self.controls.append(cardscroll)
        for c in cards:
            r=box(False,4); cardlist.append(r)
            b=button(self.card_caption(c),lambda k=c["id"]:self.select(k)); self.card_buttons[c["id"]]=b
            b.set_hexpand(True); r.append(b)
            b=button("↑",lambda k=c["id"]:self.move(k,-1)); b.set_sensitive(c is not cards[0]); r.append(b)
            b=button("↓",lambda k=c["id"]:self.move(k,1)); b.set_sensitive(c is not cards[-1]); r.append(b)
        c=next((c for c in cards if c["id"]==self.selected_id),None)
        if not c: return
        self.controls.append(Gtk.Separator()); self.controls.append(section("Selected card"))
        actions=box(False,6); self.controls.append(actions)
        b=button("Duplicate",self.duplicate); b.set_sensitive(len(cards)<MAX_CARDS); actions.append(b)
        actions.append(button("Delete",self.delete,"destructive-action"))
        entry(self.controls,"Title",c["title"],100,lambda v:self.change(c,"title",v))
        if c["kind"] in ("metric","history","action"):
            options=SOURCES if c["kind"]=="metric" else HISTORY if c["kind"]=="history" else ACTIONS
            dropdown(self.controls,"Data / destination",options,c["source"],lambda v:self.change(c,"source",v))
        if c["kind"]=="metric":
            entry(self.controls,"Filesystem mount (for disk metrics)",c["mount"],512,lambda v:self.change(c,"mount",v))
        if c["kind"] in ("note","action"):
            self.controls.append(label("Text"))
            tv=Gtk.TextView(wrap_mode=Gtk.WrapMode.WORD_CHAR); buf=tv.get_buffer(); buf.set_text(c["note"])
            area=scroll(tv); area.set_size_request(-1,90); area.set_vexpand(False); self.controls.append(area)
            def on_text(b):
                s=b.get_text(b.get_start_iter(),b.get_end_iter(),True)
                if len(s)>2000: b.set_text(s[:2000]); return
                self.change(c,"note",s)
            buf.connect("changed",on_text)
        number(self.controls,"Width (columns)",c["span"],1,4,lambda v:self.change(c,"span",v))
        dropdown(self.controls,"Height",{"compact":"Compact","normal":"Normal","tall":"Tall"},c["height"],lambda v:self.change(c,"height",v))
        dropdown(self.controls,"Value text size",{"small":"Small","normal":"Normal","large":"Large"},c["text_size"],lambda v:self.change(c,"text_size",v))
        for key,name in (("hidden","Hide card"),("show_title","Show title"),("show_detail","Show details"),("show_bar","Show meters / chart")):
            check(self.controls,name,c[key],lambda v,k=key:self.change(c,k,v))
        self.controls.append(section("Card colors"))
        for k in COLORS: color_picker(self.controls,COLOR_LABELS[k],c["colors"][k],lambda v,k=k:self.change(c["colors"],k,v))
    def refresh_controls(self):
        if not self.closed: self.draw_controls()
        return False
    def add_card(self,kind):
        if len(self.state["cards"])>=MAX_CARDS: return
        c=card(kind); self.state["cards"].append(c); self.selected_id=c["id"]
        self.inherit=False; self.draw_controls(); self.queue_preview()
    def move(self,key,delta):
        if move_card(self.state,key,delta):
            self.selected_id=key; self.inherit=False; self.draw_controls(); self.queue_preview()
    def duplicate(self):
        try: c=duplicate_card(self.state,self.selected_id)
        except HarborError as exc: self.status.set_text(str(exc)); return
        self.selected_id=c["id"]; self.inherit=False; self.draw_controls(); self.queue_preview()
    def delete(self):
        self.state["cards"]=[c for c in self.state["cards"] if c["id"]!=self.selected_id]
        self.selected_id=self.state["cards"][0]["id"] if self.state["cards"] else None
        self.inherit=False; self.draw_controls(); self.queue_preview()
    def save(self):
        if self.closed: return
        if not self.host.pro: self.status.set_text("Pro is required to save a custom layout."); return
        try:
            if getattr(self,"inherit",False) and self.scope==self.profile_id and self.scope is not None:
                clear_override(self.host.store.root,self.host.pro,self.scope)
            else: save_dashboard(self.host.store.root,self.host.pro,self.state,self.scope)
        except (OSError,HarborError) as exc: self.status.set_text(str(exc)); return
        self.close(); self.host.on_dashboard_saved()
