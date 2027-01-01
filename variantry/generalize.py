"""Lift a rule learned from one project's fix to the rest of its vulnerability class.

A fix in project A teaches `subprocess.run(..., shell=True)`; project B's next bug is
`subprocess.check_output(..., shell=True)`. The synthesizer only sees A's code, so it
never writes B's rule. This module adds those siblings, deterministically:

  * sink families: APIs that are interchangeable for one bug class, with the
    positional index of the argument that matters in each member (Go's
    CommandContext takes a context first, so Command's arg 0 is its arg 1);
  * value families: unsafe constants that mean the same thing (MD5, MD4, SHA-1 ...).

Only conditions that mean the same on every member are carried over (a keyword that
exists on all of them, a positional argument at its mapped index, or no condition).
Lifted rules are marked, keep their source's CWE, and still go through the learned
noise filter before they are deployed.
"""
from __future__ import annotations

import copy

# family: {member call: index of the "payload" argument, or None if positional conditions don't carry over}
SINK_FAMILIES = {
    "python": [
        {"subprocess.run": 0, "subprocess.call": 0, "subprocess.check_call": 0, "subprocess.check_output": 0, "subprocess.Popen": 0},
        {"os.system": 0, "os.popen": 0},
        {"yaml.load": 0, "yaml.load_all": 0},
        {"pickle.loads": 0, "pickle.load": 0, "dill.loads": 0, "marshal.loads": 0, "jsonpickle.decode": 0},
        {"xml.etree.ElementTree.fromstring": 0, "xml.etree.ElementTree.XML": 0, "xml.etree.ElementTree.parse": 0,
         "xml.dom.minidom.parseString": 0, "xml.dom.minidom.parse": 0, "xml.sax.parseString": 0,
         "lxml.etree.fromstring": 0, "lxml.etree.XML": 0, "lxml.etree.parse": 0},
        {"requests.get": 0, "requests.post": 0, "requests.put": 0, "requests.patch": 0, "requests.delete": 0,
         "requests.head": 0, "requests.request": 1, "httpx.get": 0, "httpx.post": 0, "httpx.request": 1},
        {"tarfile.open().extractall": 0, "tarfile.open().extract": 1, "tarfile.TarFile().extractall": 0},
        {"hashlib.md5": 0, "hashlib.sha1": 0},
        {"jinja2.Environment": None, "jinja2.Template": None},
        {".execute": 0, ".executemany": 0, ".executescript": 0},
    ],
    "go": [
        {"os/exec.Command": 0, "os/exec.CommandContext": 1},
        {"database/sql.DB.Query": 0, "database/sql.DB.QueryRow": 0, "database/sql.DB.Exec": 0,
         "database/sql.DB.QueryContext": 1, "database/sql.DB.QueryRowContext": 1, "database/sql.DB.ExecContext": 1,
         "database/sql.Tx.Query": 0, "database/sql.Tx.Exec": 0},
        {"crypto/md5.Sum": 0, "crypto/md5.New": None, "crypto/sha1.Sum": 0, "crypto/sha1.New": None},
        {"math/rand.Read": 0, "math/rand.Int": None, "math/rand.Intn": 0, "math/rand.Int63": None},
        {"text/template.New": 0, "text/template.Must": 0},
    ],
    "java": [
        {"java.lang.Runtime.getRuntime().exec": 0, "java.lang.ProcessBuilder": 0},
        {"java.sql.Statement.executeQuery": 0, "java.sql.Statement.executeUpdate": 0, "java.sql.Statement.execute": 0,
         "java.sql.Statement.addBatch": 0},
        {"java.security.MessageDigest.getInstance": 0, "javax.crypto.Cipher.getInstance": 0},
        {"java.util.Random": None, "java.lang.Math.random": None},
        {"java.io.ObjectInputStream": 0, "java.beans.XMLDecoder": 0},
    ],
}

# unsafe constants that are interchangeable for one bug class
VALUE_FAMILIES = [
    {"MD5", "MD4", "MD2", "SHA1", "SHA-1", "md5", "sha1"},
    {"DES", "DESede", "RC4", "RC2", "Blowfish"},
    {"AES/ECB/PKCS5Padding", "AES/ECB/NoPadding", "AES", "DES/ECB/PKCS5Padding"},
    {"crypto/tls.VersionTLS10", "crypto/tls.VersionTLS11", "crypto/tls.VersionSSL30"},
    {"sh", "bash", "/bin/sh", "/bin/bash", "zsh", "cmd", "cmd.exe", "powershell"},
]


def _calls(rule):
    c = rule.get("call")
    return [c] if isinstance(c, str) else list(c or [])


def _family(call: str, lang: str):
    for fam in SINK_FAMILIES.get(lang, []):
        if call in fam:
            return fam
    return None


def _lift_values(rule):
    """Extend constant_in conditions with the rest of their value family."""
    out = copy.deepcopy(rule)
    changed = False
    for conds in (out.get("args") or {}, out.get("kwargs") or {}):
        for k, cond in conds.items():
            if isinstance(cond, dict) and "constant_in" in cond or isinstance(cond, dict) and "in" in cond:
                op = "constant_in" if "constant_in" in cond else "in"
                vals = list(cond[op])
                for fam in VALUE_FAMILIES:
                    if any(isinstance(v, str) and v in fam for v in vals):
                        new = sorted(fam - set(vals))
                        if new:
                            cond[op] = vals + new
                            vals = cond[op]
                            changed = True
    return out if changed else None


def lift(rule: dict, lang: str) -> list[dict]:
    """Sibling rules for the rule's vulnerability class (never includes the rule itself)."""
    out = []
    v = _lift_values(rule)
    if v is not None:
        v["id"] = rule["id"] + "~values"
        v["lifted_from"] = rule["id"]
        out.append(v)
    calls = _calls(rule)
    if len(calls) != 1 or rule.get("unguarded") or rule.get("after"):
        return out
    call = calls[0]
    fam = _family(call, lang)
    if not fam:
        return out
    src_idx = fam[call]
    for member, idx in fam.items():
        if member == call:
            continue
        new = {k: copy.deepcopy(v) for k, v in rule.items() if k not in ("id", "call", "args", "_tier", "lifted_from")}
        args = rule.get("args") or {}
        if args:
            if src_idx is None or idx is None or set(args) != {str(src_idx)}:
                continue  # positional meaning doesn't carry over
            new["args"] = {str(idx): copy.deepcopy(args[str(src_idx)])}
        new["call"] = member
        new["id"] = f"{rule['id']}~{member}"
        new["lifted_from"] = rule["id"]
        out.append(new)
    return out
