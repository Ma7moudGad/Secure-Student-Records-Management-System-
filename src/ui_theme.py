import tkinter as tk
from tkinter import ttk, messagebox
import customtkinter as ctk
from typing import Any, Callable, Dict, List, Optional, Sequence


# ---------------------------------------------------------
# 1. Unified Colors and Fonts (Frozen Public API)
# ---------------------------------------------------------
COLORS = {
    "bg_main": "#0F172A",       # Dark main background
    "bg_card": "#1E293B",       # Card background
    "bg_input": "#334155",      # Input fields
    "primary": "#2563EB",       # Primary blue
    "primary_hover": "#1D4ED8",
    "success": "#16A34A",       # Green (Approve / Save)
    "success_hover": "#15803D",
    "danger": "#DC2626",        # Red (Deny / Delete / Logout)
    "danger_hover": "#B91C1C",
    "warning": "#D97706",       # Warning orange
    "text_primary": "#F8FAFC",  # White text
    "text_muted": "#94A3B8",    # Secondary text
    "border": "#334155",
}

FONTS = {
    "title": ("Segoe UI", 22, "bold"),
    "heading": ("Segoe UI", 16, "bold"),
    "subheading": ("Segoe UI", 13, "bold"),
    "body": ("Segoe UI", 12),
    "small": ("Segoe UI", 11),
    "mono": ("Consolas", 11),
}


def apply_theme() -> None:
    ctk.set_appearance_mode("dark")
    ctk.set_default_color_theme("blue")


# ---------------------------------------------------------
# 2. Unified Components (AppCard, AppButton, AppTable)
# ---------------------------------------------------------
class AppCard(ctk.CTkFrame):
    """Unified container with rounded corners and an optional title."""

    def __init__(self, master: Any, title: Optional[str] = None, **kwargs: Any) -> None:
        defaults = {
            "fg_color": COLORS["bg_card"],
            "corner_radius": 10,
            "border_width": 1,
            "border_color": COLORS["border"],
        }
        defaults.update(kwargs)
        super().__init__(master, **defaults)

        if title:
            self.title_label = ctk.CTkLabel(
                self,
                text=title,
                font=FONTS["heading"],
                text_color=COLORS["text_primary"],
            )
            self.title_label.pack(anchor="w", padx=16, pady=(14, 8))


class AppButton(ctk.CTkButton):
    """Unified button supporting variants: primary | success | danger | secondary."""

    def __init__(
        self,
        master: Any,
        text: str,
        command: Optional[Callable[[], Any]] = None,
        variant: str = "primary",
        **kwargs: Any,
    ) -> None:
        palette = {
            "primary": (COLORS["primary"], COLORS["primary_hover"]),
            "success": (COLORS["success"], COLORS["success_hover"]),
            "danger": (COLORS["danger"], COLORS["danger_hover"]),
            "secondary": (COLORS["bg_input"], COLORS["border"]),
        }
        fg, hover = palette.get(variant, palette["primary"])

        defaults = {
            "text": text,
            "command": command,
            "fg_color": fg,
            "hover_color": hover,
            "text_color": COLORS["text_primary"],
            "font": FONTS["subheading"],
            "corner_radius": 8,
            "height": 36,
        }
        defaults.update(kwargs)
        super().__init__(master, **defaults)


class AppTable(ctk.CTkFrame):
    """Unified data table built on ttk.Treeview matching the dark theme."""

    def __init__(
        self,
        master: Any,
        columns: Sequence[str],
        headings: Optional[Sequence[str]] = None,
        height: int = 10,
        on_select: Optional[Callable[[Optional[Dict[str, Any]]], None]] = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(master, fg_color=COLORS["bg_card"], corner_radius=8, **kwargs)
        self.columns = list(columns)
        self._on_select = on_select
        self._row_data: Dict[str, Dict[str, Any]] = {}

        style = ttk.Style()
        style.theme_use("clam")
        style.configure(
            "SRMS.Treeview",
            background=COLORS["bg_card"],
            foreground=COLORS["text_primary"],
            fieldbackground=COLORS["bg_card"],
            borderwidth=0,
            rowheight=28,
            font=FONTS["body"],
        )
        style.configure(
            "SRMS.Treeview.Heading",
            background=COLORS["bg_input"],
            foreground=COLORS["text_primary"],
            relief="flat",
            font=FONTS["subheading"],
        )
        style.map(
            "SRMS.Treeview",
            background=[("selected", COLORS["primary"])],
            foreground=[("selected", COLORS["text_primary"])],
        )

        self.tree = ttk.Treeview(
            self,
            columns=self.columns,
            show="headings",
            height=height,
            style="SRMS.Treeview",
            selectmode="browse",
        )

        header_texts = list(headings) if headings else self.columns
        for col, text in zip(self.columns, header_texts):
            self.tree.heading(col, text=text)
            self.tree.column(col, anchor="w", width=130, stretch=True)

        vsb = ttk.Scrollbar(self, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=vsb.set)

        self.tree.pack(side="left", fill="both", expand=True, padx=(8, 0), pady=8)
        vsb.pack(side="right", fill="y", padx=(0, 6), pady=8)

        if self._on_select:
            self.tree.bind("<<TreeviewSelect>>", self._handle_select)

    def _handle_select(self, _event: Any) -> None:
        if self._on_select:
            self._on_select(self.get_selected())

    def set_rows(self, rows: List[Dict[str, Any]]) -> None:
        self.clear()
        for idx, row in enumerate(rows):
            iid = str(idx)
            values = [row.get(col, "") for col in self.columns]
            self.tree.insert("", "end", iid=iid, values=values)
            self._row_data[iid] = row

    def clear(self) -> None:
        for item in self.tree.get_children():
            self.tree.delete(item)
        self._row_data.clear()

    def get_selected(self) -> Optional[Dict[str, Any]]:
        selected = self.tree.selection()
        if not selected:
            return None
        return self._row_data.get(selected[0])


# ---------------------------------------------------------
# 3. Unified Message Dialogs (Error / Info / Confirm)
# ---------------------------------------------------------
def show_error(message: str, title: str = "Security / System Error") -> None:
    messagebox.showerror(title, message)


def show_info(message: str, title: str = "Information") -> None:
    messagebox.showinfo(title, message)


def ask_confirm(message: str, title: str = "Confirm Action") -> bool:
    return messagebox.askyesno(title, message)