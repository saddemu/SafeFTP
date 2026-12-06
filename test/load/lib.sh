# shellcheck shell=bash
# Shared helpers for throughput.sh and idle.sh (sourced, not executed).
# Everything printed here is privacy-safe by construction: CPU model, core
# count, RAM, OS/kernel and filesystem type only. No hostname, user name, home
# path or IP address ever leaves these functions.

# skip_or_fail PREFIX MESSAGE: exit 0 with SKIP locally, exit 1 when CI=true.
skip_or_fail() {
	if [ "${CI:-}" = "true" ]; then
		echo "$1: FAIL: $2" >&2
		exit 1
	fi
	echo "$1: SKIP: $2" >&2
	exit 0
}

# median_of N... : median of numbers (python3, floats).
median_of() {
	python3 -I -c 'import sys,statistics as s; print(s.median(float(a) for a in sys.argv[1:]))' "$@"
}

# host_cpu / host_cores / host_ram / host_os / host_fs DIR
host_cpu() {
	case "$(uname -s)" in
		Darwin) sysctl -n machdep.cpu.brand_string 2>/dev/null ;;
		Linux) sed -n 's/^model name[[:space:]]*:[[:space:]]*//p' /proc/cpuinfo | head -1 ;;
		*) echo unknown ;;
	esac
}
host_cores() { getconf _NPROCESSORS_ONLN 2>/dev/null || echo unknown; }
host_ram() {
	local b=""
	case "$(uname -s)" in
		Darwin) b="$(sysctl -n hw.memsize 2>/dev/null)" ;;
		Linux) b="$(awk '/^MemTotal:/ {print $2*1024}' /proc/meminfo 2>/dev/null)" ;;
	esac
	if [ -n "$b" ]; then python3 -I -c 'import sys; print("%.1f GiB" % (int(sys.argv[1])/2**30))' "$b"; else echo unknown; fi
}
host_os() { uname -sr; }
host_fs() { # filesystem type of the directory $1 (type only, no device or mount point)
	local d="$1" dev t=""
	case "$(uname -s)" in
		Linux) t="$(stat -f -c %T "$d" 2>/dev/null)" ;;
		Darwin)
			dev="$(df "$d" 2>/dev/null | awk 'NR==2 {print $1}')"
			[ -n "$dev" ] && t="$(mount | awk -v d="$dev" '$1 == d {print $0; exit}' | sed -n 's/.*(\([a-z0-9_]*\),.*/\1/p')"
			;;
	esac
	echo "${t:-unknown}"
}
print_host_lines() { # DIR
	echo "HOST: cpu=$(host_cpu)"
	echo "HOST: cores=$(host_cores)"
	echo "HOST: ram=$(host_ram)"
	echo "HOST: os=$(host_os)"
	echo "HOST: fs=$(host_fs "$1")"
}

# pick_port: a free loopback port. The config validator rejects port 0, so the
# port is picked up front; the bind is the real arbiter and callers retry on
# "address already in use".
pick_port() {
	python3 -I -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()'
}

# make_files DIR COUNT SIZE: COUNT files of SIZE bytes in nested dirs (200 per dir).
make_files() {
	python3 -I - "$1" "$2" "$3" <<'PY'
import os, sys
root, n, size = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
body = b"x" * size
per = 200
for i in range(n):
    d = os.path.join(root, "d%04d" % (i // per))
    if i % per == 0:
        os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "f%07d" % i), "wb") as f:
        f.write(body)
PY
}

# san: stdin -> stdout with the temp dir ($tmp), $HOME and the remote target
# hidden. Replacement is literal (python str.replace, values passed through the
# environment), so paths containing regex or sed metacharacters are safe.
# $SAN_REMOTE holds newline-separated values (raw URL, netloc with credentials,
# hostname) that become <remote>. HOME is skipped when empty or "/".
san() {
	SAN_TMP="${tmp:-}" SAN_HOME="${HOME:-}" SAN_REMOTE="${SAN_REMOTE:-}" python3 -I -c '
import os, sys
subs = [(os.environ["SAN_TMP"], "<tmp>"), (os.environ["SAN_HOME"], "<home>")]
subs += [(v, "<remote>") for v in os.environ["SAN_REMOTE"].split("\n")]
subs = sorted((s for s in subs if s[0] and s[0] != "/"), key=lambda s: -len(s[0]))
data = sys.stdin.read()
for old, new in subs:
    data = data.replace(old, new)
sys.stdout.write(data)
'
}

# set_san_remote URL: registers everything identifying the target (raw URL,
# netloc incl. credentials and port, hostname, bracketed IPv6 form) for san.
set_san_remote() {
	SAN_REMOTE="$(python3 -I -c '
import sys
from urllib.parse import urlsplit
u = sys.argv[1]
p = urlsplit(u)
vals = [u, p.netloc, p.hostname or ""]
if p.hostname and ":" in p.hostname:
    vals.append("[" + p.hostname + "]")
print("\n".join(v for v in vals if v))
' "$1")"
}

# need_space DIR BYTES WHAT: fail early when the filesystem of DIR has less
# than BYTES free (callers define fail()).
need_space() {
	local free_kib
	free_kib="$(df -Pk "$1" | awk 'NR==2 {print $4}')"
	if [ -z "$free_kib" ] || [ $((free_kib * 1024)) -lt "$2" ]; then
		fail "not enough free disk space for $3: need about $(($2 / 1048576)) MiB in the temp directory (free: $((${free_kib:-0} / 1024)) MiB)"
	fi
}
