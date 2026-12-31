"""Global appearance preferences, separate from Pro dashboard editing."""
import gi
gi.require_version('Adw','1')
gi.require_version('Gtk','4.0')
from gi.repository import Adw, Gdk, Gtk
from .appearance import DEFAULTS, load_appearance, save_appearance, appearance_css
from .widgets import box, label, button

class AppearanceMixin:
    def init_appearance(self):
        self.appearance=load_appearance(self.store.root)
        self.appearance_provider=None
        self.appearance_window=None
        self.add_css_class("sh-main")

    def apply_appearance(self):
        value=self.appearance
        style=Adw.StyleManager.get_default()
        style.set_color_scheme({"system":Adw.ColorScheme.DEFAULT,"light":Adw.ColorScheme.FORCE_LIGHT,
                               "dark":Adw.ColorScheme.FORCE_DARK}[value["theme"]])
        display=Gdk.Display.get_default()
        provider=Gtk.CssProvider()
        provider.load_from_data(appearance_css(value).encode())
        Gtk.StyleContext.add_provider_for_display(display,provider,Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION+1)
        if self.appearance_provider is not None:
            Gtk.StyleContext.remove_provider_for_display(display,self.appearance_provider)
        self.appearance_provider=provider
        self.sidebar.set_size_request(value["sidebar"],-1)

    def close_appearance(self):
        if self.appearance_window is not None: self.appearance_window.close()
        if self.appearance_provider is not None:
            Gtk.StyleContext.remove_provider_for_display(Gdk.Display.get_default(),self.appearance_provider)
            self.appearance_provider=None

    def open_appearance(self):
        if self.appearance_window is not None:
            self.appearance_window.present(); return
        win=Adw.Window(transient_for=self,modal=True,title="Appearance",default_width=460,default_height=520)
        self.appearance_window=win
        root=box(spacing=0); win.set_content(root); root.append(Adw.HeaderBar())
        form=box(spacing=14,css="page")
        for fn in (form.set_margin_start,form.set_margin_end,form.set_margin_top,form.set_margin_bottom): fn(12)
        sc=Gtk.ScrolledWindow(hscrollbar_policy=Gtk.PolicyType.NEVER)
        sc.set_child(form); sc.set_vexpand(True); root.append(sc)
        form.append(label("Appearance","heading"))
        form.append(label("Choose how ServerHarbor looks on this computer.","muted",True))
        theme=Gtk.DropDown.new_from_strings(["Follow system","Light","Dark"])
        density=Gtk.DropDown.new_from_strings(["Comfortable","Compact"])
        accent=Gtk.ColorButton(); accent.set_use_alpha(False)
        accent_theme=Gtk.CheckButton(label="Use system accent")
        opacity=Gtk.Scale.new_with_range(Gtk.Orientation.HORIZONTAL,88,100,1); opacity.set_digits(0); opacity.set_hexpand(True); opacity.set_draw_value(True)
        sidebar=Gtk.Scale.new_with_range(Gtk.Orientation.HORIZONTAL,205,300,5); sidebar.set_digits(0); sidebar.set_hexpand(True); sidebar.set_draw_value(True)
        for title,control in (("Theme",theme),("Spacing",density),("Accent color",accent_theme),("Custom accent",accent),("Window background opacity (%)",opacity),("Sidebar width (px)",sidebar)):
            row=box(spacing=4); row.append(label(title,"section")); row.append(control); form.append(row)
        form.append(label("Transparency depends on your compositor; text stays fully opaque. Pro dashboard cards have their own editor.","muted",True))
        status=label("Changes apply when saved.","muted",True); form.append(status)
        def fill(value):
            theme.set_selected(("system","light","dark").index(value["theme"]))
            density.set_selected(("comfortable","compact").index(value["density"]))
            accent_theme.set_active(not value["accent"])
            color=Gdk.RGBA(); color.parse(value["accent"] or "#3584e4"); accent.set_rgba(color)
            accent.set_sensitive(bool(value["accent"]))
            opacity.set_value(value["opacity"]); sidebar.set_value(value["sidebar"])
        accent_theme.connect("toggled",lambda w:accent.set_sensitive(not w.get_active()))
        fill(self.appearance)
        def save():
            c=accent.get_rgba()
            color="" if accent_theme.get_active() else "#%02x%02x%02x"%tuple(round(x*255) for x in (c.red,c.green,c.blue))
            value=dict(theme=("system","light","dark")[theme.get_selected()],
                      density=("comfortable","compact")[density.get_selected()],
                      accent=color,opacity=round(opacity.get_value()),sidebar=round(sidebar.get_value()))
            try: self.appearance=save_appearance(self.store.root,value)
            except OSError: status.set_text("Could not save appearance. Check local settings permissions."); return
            self.apply_appearance(); win.close()
        actions=box(False,8); actions.set_margin_start(12); actions.set_margin_end(12); actions.set_margin_bottom(12)
        actions.append(button("Reset",lambda:fill(DEFAULTS)))
        cancel=button("Cancel",win.close); cancel.set_hexpand(True); actions.append(cancel)
        actions.append(button("Save",save,"suggested-action")); root.append(actions)
        def closed(*_):
            self.appearance_window=None
            return False
        win.connect("close-request",closed); win.present()
