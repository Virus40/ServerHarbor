"""Shared GTK widgets."""
from gi.repository import Gtk

def box(vertical=True, spacing=10, css=None):
    b=Gtk.Box(orientation=Gtk.Orientation.VERTICAL if vertical else Gtk.Orientation.HORIZONTAL,spacing=spacing)
    if css: b.add_css_class(css)
    return b

def label(s="",css=None,wrap=False,selectable=False):
    l=Gtk.Label(label=s,xalign=0,wrap=wrap,selectable=selectable)
    if css: l.add_css_class(css)
    return l

def button(title,fn,css=None):
    b=Gtk.Button(label=title)
    b.connect("clicked",lambda *_: fn())
    if css: b.add_css_class(css)
    return b

def release_focus(widget):
    """Clear root focus *before* hiding/removing a focused subtree."""
    root=widget.get_root()
    if root is None or not isinstance(root,Gtk.Window): return
    focus=root.get_focus()
    # Do not call is_ancestor on a detached widget or disturb focus elsewhere.
    while focus is not None:
        if focus is widget:
            root.set_focus(None)
            return
        focus=focus.get_parent()

def clear(b):
    release_focus(b)
    # Hold the current child until the remove call returns.
    while (child:=b.get_first_child()) is not None:
        b.remove(child)

def scroll(child):
    s=Gtk.ScrolledWindow(hscrollbar_policy=Gtk.PolicyType.NEVER,vscrollbar_policy=Gtk.PolicyType.AUTOMATIC)
    s.set_child(child); s.set_vexpand(True); s.set_hexpand(True)
    return s

