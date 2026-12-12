"""Small native GTK3/X11 panel. No extra system packages; all commands are fixed or validated."""
from __future__ import annotations
import ctypes as C
import datetime
import os
import re
import subprocess
from pathlib import Path
from config import APP_REGISTRY, OPTIONAL_APP_CATALOG, HOME_DIR

P = C.c_void_p
I = C.c_int
U = C.c_uint
S = C.c_char_p
UL = C.c_ulong
gtk = C.CDLL("libgtk-3.so.0")
gdk = C.CDLL("libgdk-3.so.0")
gobj = C.CDLL("libgobject-2.0.so.0")
glib = C.CDLL("libglib-2.0.so.0")
x11 = C.CDLL("libX11.so.6")

def bind(lib, name, result, *args):
    fn = getattr(lib, name)
    fn.restype = result
    fn.argtypes = args
    return fn

init = bind(gtk,"gtk_init",None,P,P)
win_new = bind(gtk,"gtk_window_new",P,I)
title = bind(gtk,"gtk_window_set_title",None,P,S)
decor = bind(gtk,"gtk_window_set_decorated",None,P,I)
hint = bind(gtk,"gtk_window_set_type_hint",None,P,I)
above = bind(gtk,"gtk_window_set_keep_above",None,P,I)
skip = bind(gtk,"gtk_window_set_skip_taskbar_hint",None,P,I)
sticky = bind(gtk,"gtk_window_stick",None,P)
focus = bind(gtk,"gtk_window_set_accept_focus",None,P,I)
move = bind(gtk,"gtk_window_move",None,P,I,I)
resize = bind(gtk,"gtk_window_resize",None,P,I,I)
box_new = bind(gtk,"gtk_box_new",P,I,I)
pack = bind(gtk,"gtk_box_pack_start",None,P,P,I,I,U)
add = bind(gtk,"gtk_container_add",None,P,P)
border = bind(gtk,"gtk_container_set_border_width",None,P,U)
button = bind(gtk,"gtk_button_new_with_label",P,S)
label = bind(gtk,"gtk_label_new",P,S)
set_label = bind(gtk,"gtk_label_set_text",None,P,S)
show = bind(gtk,"gtk_widget_show_all",None,P)
destroy = bind(gtk,"gtk_widget_destroy",None,P)
get_gwindow = bind(gtk,"gtk_widget_get_window",P,P)
set_size = bind(gtk,"gtk_widget_set_size_request",None,P,I,I)
screen_default = bind(gdk,"gdk_screen_get_default",P)
screen_width = bind(gdk,"gdk_screen_get_width",I,P)
screen_height = bind(gdk,"gdk_screen_get_height",I,P)
xid_for = bind(gdk,"gdk_x11_window_get_xid",UL,P)
xdisplay_for = bind(gdk,"gdk_x11_display_get_xdisplay",P,P)
display_default = bind(gdk,"gdk_display_get_default",P)
atom = bind(x11,"XInternAtom",UL,P,S,I)
change = bind(x11,"XChangeProperty",I,P,UL,UL,UL,I,I,P,I)
flush = bind(x11,"XFlush",I,P)
menu_new = bind(gtk,"gtk_menu_new",P)
menu_item = bind(gtk,"gtk_menu_item_new_with_label",P,S)
append = bind(gtk,"gtk_menu_shell_append",None,P,P)
popup = bind(gtk,"gtk_menu_popup_at_widget",None,P,P,I,I,P)
signal = bind(gobj,"g_signal_connect_data",UL,P,S,P,P,P,I)
CALL = C.CFUNCTYPE(None,P,P)
TIMER = C.CFUNCTYPE(I,P)
timeout = bind(glib,"g_timeout_add",U,U,TIMER,P)
main = bind(gtk,"gtk_main",None)
quit_main = bind(gtk,"gtk_main_quit",None)
callbacks = []
task_callbacks = []
task_widgets = []
last_tasks = None
last_geometry = None
last_desktop = False
last_workspace = -1

def b(s): return str(s).encode("utf-8",errors="replace")

def connect(widget, event, fn, bucket=callbacks):
    @CALL
    def callback(_widget,_data):
        try: fn()
        except Exception as exc: print("panel action:", exc, flush=True)
    bucket.append(callback)
    signal(widget,b(event),C.cast(callback,P),None,None,0)

def run(*args):
    try:
        return subprocess.run(args,capture_output=True,text=True,timeout=2,check=False).stdout
    except (OSError, subprocess.TimeoutExpired): return ""

def launch(app):
    if app == "firefox":
        for line in run("/usr/bin/wmctrl","-lx").splitlines():
            p=line.split(None,4)
            if len(p)>=3 and "firefox" in p[2].lower() and re.fullmatch(r"0x[0-9a-fA-F]+",p[0]):
                run("/usr/bin/wmctrl","-k","off")
                run("/usr/bin/wmctrl","-i","-a",p[0])
                return
        set_label(notice,b("Open Firefox from web Apps"))
        return
    spec = APP_REGISTRY.get(app)
    if spec is None or not Path(spec.command[0]).is_file(): return
    argv=list(spec.command)
    if app=="pcmanfm": argv.extend(["--profile=lingdesktop-wallpaper",str(HOME_DIR)])
    subprocess.Popen(argv,cwd=str(HOME_DIR),stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)

def show_desktop():
    global last_desktop
    showing = "_NET_SHOWING_DESKTOP(CARDINAL) = 1" in run("/usr/bin/xprop","-root","_NET_SHOWING_DESKTOP")
    run("/usr/bin/wmctrl","-k","off" if showing else "on")
    last_desktop=not showing

def workspace_next():
    rows=run("/usr/bin/wmctrl","-d").splitlines()
    active=next((i for i,row in enumerate(rows) if " * " in row),0)
    if rows: run("/usr/bin/wmctrl","-s",str((active+1)%len(rows)))

def make_button(caption,fn,container,expand=False,bucket=callbacks):
    w=button(b(caption)); pack(container,w,int(expand),int(expand),0)
    connect(w,"clicked",fn,bucket); return w

def configure_dock():
    global last_geometry
    scr=screen_default(); w=screen_width(scr); h=screen_height(scr)
    if (w,h)==last_geometry:return
    last_geometry=(w,h)
    resize(window,w,40); move(window,0,h-40)
    gd=get_gwindow(window)
    if gd:
        d=xdisplay_for(display_default()); wid=xid_for(gd)
        card=atom(d,b"CARDINAL",0)
        for name,values in [(b"_NET_WM_STRUT",[0,0,0,40]),(b"_NET_WM_STRUT_PARTIAL",[0,0,0,40,0,0,0,0,0,0,0,w-1])]:
            data=(UL*len(values))(*values)
            change(d,wid,atom(d,name,0),card,32,0,C.cast(data,P),len(values))
        flush(d)

def refresh(_data=None):
    global last_tasks,last_workspace
    try:
        configure_dock()
        rows=[]
        for line in run("/usr/bin/wmctrl","-lx").splitlines():
            p=line.split(None,4)
            if len(p)<5 or not re.fullmatch(r"0x[0-9a-fA-F]+",p[0]):continue
            if p[1]=="-1" or "lingdesktop panel" in p[4].lower() or p[4]=="Desktop":continue
            rows.append((p[0],p[4][:32]))
        rows=rows[:10]
        if rows!=last_tasks:
            for w in task_widgets:destroy(w)
            task_widgets.clear(); task_callbacks.clear()
            for wid,caption in rows:
                def activate(wid=wid):
                    run("/usr/bin/wmctrl","-k","off")
                    run("/usr/bin/wmctrl","-i","-a",wid)
                task_widgets.append(make_button(caption,activate,tasks,True,task_callbacks))
            show(tasks); last_tasks=rows
        set_label(clock,b(datetime.datetime.now().strftime("%H:%M")))
    except Exception as exc:print("panel refresh:",exc,flush=True)
    return 1

init(None,None)
window=win_new(0); title(window,b"LingDesktop Panel")
decor(window,0); hint(window,6); above(window,1); skip(window,1); sticky(window); focus(window,0)
root=box_new(0,4); border(root,3); add(window,root)
apps_button=button(b"Applications"); pack(root,apps_button,0,0,0)
menu=menu_new()
for caption,app in [("Firefox","firefox"),("Files","pcmanfm"),("Text Editor","mousepad"),("Terminal","lxterminal"),("PDF Viewer","mupdf"),("Calculator","xcalc")]:
    item=menu_item(b(caption)); append(menu,item); connect(item,"activate",lambda app=app:launch(app))
show(menu)
connect(apps_button,"clicked",lambda:popup(menu,apps_button,1,7,None))
make_button("Show Desktop",show_desktop,root)
make_button("Workspace",workspace_next,root)
tasks=box_new(0,3); pack(root,tasks,1,1,0)
notice=label(b""); pack(root,notice,0,0,0)
clock=label(b""); pack(root,clock,0,0,0); set_size(clock,55,-1)
connect(window,"destroy",quit_main)
show(window)
configure_dock()
@TIMER
def tick(data): return refresh(data)
timeout(1800,tick,None)
refresh()
main()
