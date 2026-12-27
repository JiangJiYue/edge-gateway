#!/usr/bin/env sh

dns_gd_v3_add() {
    _gd_v3 add "$1" "$2"
}

dns_gd_v3_rm() {
    _gd_v3 remove "$1" "$2"
}

_gd_v3() (
    env_path="${LE_WORKING_DIR:-${HOME}/.acme.sh}/edge-gateway.env"

    _resolve() {
        # 取值顺序：当前环境 -> edge-gateway.env -> /etc/openresty/acme.env
        eval "_value=\${$1:-}"
        if [ -z "$_value" ] && [ -r "$env_path" ] && [ -r "${env_path%/*}/edge-acme-env.py" ]; then
            _value=$(python3 "${env_path%/*}/edge-acme-env.py" "$env_path" "$1") || return 1
        fi
        if [ -z "$_value" ] && [ -r /etc/openresty/acme.env ]; then
            _value=$(bash -c '. /etc/openresty/acme.env && printf "%s" "${'"$1"':-}"') || return 1
        fi
        printf '%s' "$_value"
    }

    # GoDaddy 两种凭据形式都支持：PAT（优先）或 Key/Secret 对
    GD_PAT="${GD_PAT:-$(_resolve GD_PAT)}"
    GD_Key="${GD_Key:-$(_resolve GD_Key)}"
    GD_Secret="${GD_Secret:-$(_resolve GD_Secret)}"
    ACME_PROXY="${ACME_PROXY:-$(_resolve ACME_PROXY)}"
    if [ -z "${GD_PAT}" ] && { [ -z "${GD_Key}" ] || [ -z "${GD_Secret}" ]; }; then
        _err 'GoDaddy 凭据缺失：需要 GD_PAT，或 GD_Key + GD_Secret（edge-gateway/.env）'
        return 1
    fi
    export GD_PAT GD_Key GD_Secret ACME_PROXY

    python3 - "$@" <<'PY'
import json
import os
import re
import subprocess
import sys
from urllib.parse import quote, urlencode


class APIError(Exception):
    def __init__(self, status, body):
        self.status = status
        try:
            code = json.loads(body).get("code", "")
        except (ValueError, AttributeError):
            code = ""
        detail = ": " + code if isinstance(code, str) and re.fullmatch(r"[A-Z0-9_]+", code) else ""
        super().__init__(f"GoDaddy DNS API returned HTTP {status}{detail}")


def api(method, path, payload=None):
    url = "https://api.godaddy.com/v3/domains/zones/" + path
    command = ["curl", "-q", "--silent", "--show-error", "--max-time", "20",
               "--write-out", "\n%{http_code}", "--request", method,
               "--header", "@-", "--url", url]
    if payload is not None:
        command += ["--header", "Content-Type: application/json", "--data-binary", json.dumps(payload)]
    env = os.environ.copy()
    proxy = env.pop("ACME_PROXY", "")
    pat = env.pop("GD_PAT", "")
    key = env.pop("GD_Key", "")
    secret = env.pop("GD_Secret", "")
    if pat:
        auth = "Authorization: Bearer " + pat
    else:
        auth = "Authorization: sso-key {}:{}".format(key, secret)
    if proxy:
        env.update(https_proxy=proxy, no_proxy="", NO_PROXY="")
    result = subprocess.run(command, input=(auth + "\n").encode(),
                            stdout=subprocess.PIPE, env=env, check=True)
    body, _, status_text = result.stdout.rpartition(b"\n")
    status = int(status_text)
    if not 200 <= status < 300:
        raise APIError(status, body)
    return json.loads(body) if body else None


def list_records(path, name, page):
    query = urlencode(dict(type="TXT", name=name, page=page, pageSize=100, totalRequired="true"))
    return api("GET", path + "?" + query)


def find_zone(domain):
    labels = domain.rstrip(".").encode("idna").decode("ascii").lower().split(".")
    for index in range(1, len(labels) - 1):
        zone = ".".join(labels[index:])
        name = ".".join(labels[:index])
        path = quote(zone, safe="") + "/dns-records"
        try:
            return path, name, list_records(path, name, 1)
        except APIError as error:
            if error.status != 404:
                raise
    raise ValueError("no GoDaddy DNS zone found for " + domain)


def update_record(operation, domain, value):
    path, name, records = find_zone(domain)
    record_ids = []
    total_pages = records.get("totalPages", 1)
    for page in range(1, total_pages + 1):
        if page > 1:
            records = list_records(path, name, page)
        for record in records["items"]:
            if record["type"] == "TXT" and record["name"] == name and record["data"] == value:
                if operation == "add":
                    return
                record_ids.append(record["recordId"])

    if operation == "add":
        api("POST", path, dict(type="TXT", name=name, data=value, ttl=600))
    else:
        for record_id in record_ids:
            try:
                api("DELETE", path + "/" + quote(record_id, safe=""))
            except APIError as error:
                if error.status != 404:
                    raise


try:
    update_record(*sys.argv[1:])
except APIError as error:
    sys.exit(str(error))
except subprocess.CalledProcessError as error:
    sys.exit(f"GoDaddy DNS API curl failed (exit {error.returncode})")
except (OSError, ValueError, KeyError, TypeError) as error:
    sys.exit("GoDaddy DNS API error: {}".format(error))
PY
)
