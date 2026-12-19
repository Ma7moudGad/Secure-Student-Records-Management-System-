"""
security_ui.py - Flow Control GUI lock (Bonus +2)
Owner: Abdelrahman Ahmed

Public API (keep stable - Marwan integrates it):
    install(root, on_violation=None)   call ONCE from main.py after creating the root window
    lock_panel(widget, classification) lock a panel (no-op below Secret); returns True if locked
    refresh_lock(widget)               re-scan a locked panel after adding child widgets
    unlock_panel(widget)               call on logout / panel destroy
    block_action(action, classification)  returns True (and warns) if the action must be blocked
    secure_button(button, classification, action="Export")  disable export/save/print buttons

classification: int 1..4 or "Unclassified"|"Confidential"|"Secret"|"Top Secret"
Locked panels are Secret (3) and above.

Known limit (state it in the report): a Tkinter app cannot stop OS-level
screenshots (Win+Shift+S) or a camera pointed at the screen.
"""
import time
import tkinter as tk
from tkinter import ttk, messagebox

LEVELS = {"unclassified": 1, "confidential": 2, "secret": 3, "top secret": 4, "topsecret": 4}
LOCK_THRESHOLD = 3

_locked = {}        # widget path -> classification level
_secured = set()    # widget paths already bound (avoid duplicate bindings)
_root = None
_on_violation = None
_last_msg = 0.0

_KEYS = [
    "<Control-c>", "<Control-C>", "<Control-x>", "<Control-X>",
    "<Control-v>", "<Control-V>", "<Control-a>", "<Control-A>",
    "<Control-Insert>", "<Shift-Insert>", "<Shift-Delete>",
    "<<Copy>>", "<<Cut>>", "<<Paste>>", "<<PasteSelection>>",
    "<Button-2>", "<Button-3>", "<Shift-F10>", "<App>",
]
_SELECT = ["<B1-Motion>", "<Double-Button-1>", "<Triple-Button-1>"]
_GLOBAL = ["<Control-s>", "<Control-S>", "<Control-p>", "<Control-P>",
           "<Control-e>", "<Control-E>"]


def _level(c):
    return c if isinstance(c, int) else LEVELS[str(c).strip().lower()]


def _locked_level(w):
    """Level of the locked panel that contains widget w (0 if none)."""
    while w is not None:
        lvl = _locked.get(str(w))
        if lvl:
            return lvl
        w = getattr(w, "master", None)
    return 0


def _scrub(w=None):
    target = w or _root
    if target is None:
        return
    try:
        target.clipboard_clear()
        target.clipboard_append("")
        target.update_idletasks()
    except tk.TclError:
        pass


def _violation(action, widget=None):
    global _last_msg
    _scrub(widget)
    if _on_violation:
        _on_violation(action)
    elif time.time() - _last_msg > 2:            # throttle popups
        _last_msg = time.time()
        messagebox.showwarning(
            "Flow Control",
            f"{action} is blocked on Secret / Top Secret data.")


def _deny(event):
    if not _locked_level(event.widget):          # panel was unlocked -> allow
        return None
    _violation("Copy / Paste / Context menu", event.widget)
    return "break"


def _bind_tree(w):
    if str(w) not in _secured:
        _secured.add(str(w))
        for seq in _KEYS:
            w.bind(seq, _deny, add="+")
        if isinstance(w, (tk.Text, tk.Entry, ttk.Entry, ttk.Combobox)):
            for seq in _SELECT:
                w.bind(seq, _deny, add="+")
            try:
                w.configure(exportselection=False)
                if isinstance(w, (tk.Text, tk.Entry)):
                    w.configure(selectbackground=w.cget("background"),
                                selectforeground=w.cget("foreground"))
            except tk.TclError:
                pass
        if isinstance(w, ttk.Treeview):
            w.configure(selectmode="none")
    for child in w.winfo_children():
        _bind_tree(child)


def _tick():
    """Every 400 ms: if focus is inside a locked panel, wipe the clipboard."""
    try:
        if _locked_level(_root.focus_get()):
            _scrub()
        _root.after(400, _tick)
    except (KeyError, tk.TclError):
        try:
            _root.after(400, _tick)
        except tk.TclError:
            pass                                   # root destroyed


# ------------------------------------------------------------------ public API
def install(root, on_violation=None):
    global _root, _on_violation
    _root, _on_violation = root, on_violation

    for seq in _GLOBAL:
        def guard(event, s=seq):
            if _locked_level(root.focus_get()):
                _violation("Export / Save / Print")
                return "break"
        root.bind_all(seq, guard, add="+")

    for key in ("Print", "Snapshot"):
        try:
            root.bind_all(f"<KeyRelease-{key}>",
                          lambda e: _scrub() if _locked else None, add="+")
        except tk.TclError:
            pass                      # this Tk build doesn't know that keysym

    _tick()


def lock_panel(widget, classification):
    lvl = _level(classification)
    if lvl < LOCK_THRESHOLD:
        return False
    _locked[str(widget)] = lvl
    _bind_tree(widget)
    return True


def refresh_lock(widget):
    if str(widget) in _locked:
        _bind_tree(widget)


def unlock_panel(widget):
    _locked.pop(str(widget), None)


def block_action(action, classification):
    if _level(classification) >= LOCK_THRESHOLD:
        _violation(action)
        return True
    return False


def secure_button(button, classification, action="Export"):
    if _level(classification) >= LOCK_THRESHOLD:
        button.configure(state="disabled",
                         command=lambda: block_action(action, classification))
