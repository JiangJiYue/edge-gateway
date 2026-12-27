import sys
from pathlib import Path
from urllib.parse import urlsplit


FIELDS = {
    "Ali_Key", "Ali_Secret", "GD_PAT", "GD_Key", "GD_Secret",
    "ACME_EMAIL", "ACME_STAGING", "ACME_SERVERS", "ACME_PROXY",
    "SAFELINE_API_TOKEN",
}


def read_env(path):
    config = {}
    with path.open(encoding="utf-8-sig") as env_file:
        for line_number, line in enumerate(env_file, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            key, separator, value = line.partition("=")
            key, value = key.strip(), value.strip()
            if not separator or key not in FIELDS or "\0" in value:
                raise ValueError(f"第 {line_number} 行不是支持的配置项（变量名=值）")
            if len(value) >= 2 and value[0] in "\"'" and value[-1] == value[0]:
                value = value[1:-1]
            if key == "ACME_STAGING" and value not in ("", "0", "1"):
                raise ValueError(f"第 {line_number} 行的 ACME_STAGING 应填写 0 或 1")
            if key == "ACME_PROXY" and value:
                try:
                    proxy = urlsplit(value)
                    valid = (proxy.scheme == "socks5h" and proxy.hostname
                             and proxy.port and not (proxy.path or proxy.query or proxy.fragment)
                             and not any(char.isspace() for char in value))
                except ValueError:
                    valid = False
                if not valid:
                    raise ValueError(f"第 {line_number} 行的 ACME_PROXY 格式应为 socks5h://地址:端口")
            config[key] = value
    return config


def main():
    path = Path(sys.argv[1])
    try:
        config = read_env(path)
    except (OSError, UnicodeError, ValueError) as error:
        sys.exit(f"无法读取 {path}：{error}")

    if len(sys.argv) == 3:
        print(config.get(sys.argv[2], ""))
    else:
        for key, value in config.items():
            if value:
                print(f"{key}={value}")


if __name__ == "__main__":
    main()
