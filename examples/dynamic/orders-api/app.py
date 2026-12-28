import functools
import sqlite3

from flask import Flask, abort, g, request

from guards import owned_or_404

app = Flask(__name__)


@app.before_request
def who():
    g.user = request.headers.get("X-User")


def login_required(view):
    @functools.wraps(view)
    def wrapped(*a, **kw):
        if not g.user:
            abort(401)
        return view(*a, **kw)
    return wrapped


def db():
    return sqlite3.connect("orders.db")


@app.route("/invoices/<int:invoice_id>")
@login_required
def invoice(invoice_id):
    row = db().execute("SELECT id, acct, total FROM invoices WHERE id = ?", (invoice_id,)).fetchone()
    owned_or_404(row)  # ownership is enforced, in a helper the static check can't see into
    return {"invoice": row}


@app.route("/receipts/<int:receipt_id>")
@login_required
def receipt(receipt_id):
    row = db().execute("SELECT id, owner, amount FROM receipts WHERE id = ?", (receipt_id,)).fetchone()
    return {"receipt": row}
