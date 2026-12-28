from flask import abort, g


def owned_or_404(row):
    if row is None or row[1] != g.user:
        abort(404)
