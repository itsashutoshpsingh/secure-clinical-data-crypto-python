"""
term.py
=======

Small ANSI-colour helper for the CLI. No external dependencies -- ANSI
escape codes work on Linux, macOS and modern Windows terminals.

I keep colours minimal:
    primary  blue     -- info / headers
    success  green    -- a privileged op succeeded
    warn     amber    -- DENY (correct refusal by policy)
    danger   red      -- FAIL (cryptographic check failed)
    role     magenta  -- the active role pill
    muted    grey     -- separators
"""

from __future__ import annotations

import os
import sys


# Auto-detect: don't emit colour codes if stdout is being piped to a file
# (we want clean transcripts when capturing screenshots).
USE_COLOUR = (
    sys.stdout.isatty()
    and os.environ.get("NO_COLOR", "") == ""
    and os.environ.get("TERM", "") != "dumb"
)

_RESET = "\033[0m"
_PALETTE = {
    "bold":    "\033[1m",
    "primary": "\033[38;5;75m",
    "success": "\033[38;5;78m",
    "warn":    "\033[38;5;215m",
    "danger":  "\033[38;5;203m",
    "role":    "\033[38;5;177m",
    "muted":   "\033[38;5;245m",
}


def _wrap(text: str, *styles: str) -> str:
    if not USE_COLOUR:
        return text
    return "".join(_PALETTE[s] for s in styles) + text + _RESET


def bold(s: str)    -> str: return _wrap(s, "bold")
def dim(s: str)     -> str: return _wrap(s, "muted")
def primary(s: str) -> str: return _wrap(s, "primary", "bold")
def success(s: str) -> str: return _wrap(s, "success", "bold")
def warn(s: str)    -> str: return _wrap(s, "warn", "bold")
def danger(s: str)  -> str: return _wrap(s, "danger", "bold")
def role(s: str)    -> str: return _wrap(s, "role", "bold")


# ---- Status tags used everywhere in the CLI ------------------------------

def tag_ok()   -> str: return "[ " + success("OK")   + " ]"
def tag_fail() -> str: return "["    + danger("FAIL") + "]"
def tag_deny() -> str: return "["    + warn("DENY")   + "]"


# ---- Banners --------------------------------------------------------------

def title_banner() -> str:
    bar = "=" * 60
    return "\n".join([
        dim(bar),
        bold(primary("  SCRCP  ")) +
        dim(" -- Secure Clinical Research Collaboration Platform"),
        dim("  Reference build"),
        dim(bar),
    ])


def role_banner(user_id: str, role_name: str) -> str:
    line = f"  {role_name.upper()} SESSION  *  user={user_id}  "
    pad = "-" * (60 - len(line))
    return (
        dim("+" + "-" * 58 + "+") + "\n" +
        dim("| ") + role(line) + dim(pad + "|") + "\n" +
        dim("+" + "-" * 58 + "+")
    )


def menu_header(title: str) -> str:
    return "\n" + bold(primary(title)) + "\n" + dim("-" * len(title))


def section_break() -> str:
    return dim("-" * 60)


def prompt(label: str) -> str:
    return primary(">") + " " + label
