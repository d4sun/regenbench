# PickleSentry independent scanner image (T8 / WS4).
#
# PickleSentry (https://pypi.org/project/pickle-sentry/) is an independent
# static-only pickle scanner, pinned at release 0.6.0. It is not used to tune
# the ReGenBench generator or the core panel and is reported as the independent
# held-out scanner in the evasion table.

FROM regenbench/base:0.2.0

RUN python3.13 -m pip install --no-cache-dir pickle-sentry==0.6.0

COPY wrapper.py /usr/local/bin/picklesentry-wrapper

ENTRYPOINT ["python3.13", "/usr/local/bin/picklesentry-wrapper"]
