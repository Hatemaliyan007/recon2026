#!/usr/bin/env bash
# recon.sh — attack-surface recon, terminal-only  v7.0
#
#   subfinder → dnsx → httpx → JS discovery & smart secret scan → dashboard
#   Nothing is written to disk; everything lives in a deleted temp dir.
#
# Usage:  ./recon.sh [options] [domain]
#   -r, --rate N      httpx requests/sec        (default: 150)
#       --fast        subfinder without -all (quicker, fewer sources)
#       --no-js       skip ALL JavaScript discovery & secret scanning
#       --js-hosts N  how many live hosts to pull <script> tags from (default: 40)
#       --js-max N    max distinct JS files to download & scan       (default: 60)
#       --no-sourcemaps   skip the .js.map exposure check
#       --no-entropy  skip high-entropy generic-secret detection in JS
#       --no-endpoints skip API-path mining from JS (fetch/axios/route strings)
#       --no-ptr      skip reverse-DNS (PTR) discovery
#       --ptr-max N   max IPs to reverse-resolve                     (default: 150)
#       --no-deep     skip exposed-file probe + Wayback Machine + TXT-record mining
#       --deep-hosts N  hosts to probe for exposed files/backups     (default: 30)
#       --no-bypass   skip 403/WAF method & header bypass attempts
#       --bypass-max N  max blocked hosts to test bypasses against   (default: 25)
#       --no-idb      skip Shodan InternetDB lookups on interesting IPs
#       --idb-max N   max IPs to query against InternetDB             (default: 40)
#       --no-cors     skip passive CORS-misconfiguration check
#       --no-api      skip GraphQL-introspection / Swagger-OpenAPI discovery
#       --no-buckets  skip public cloud-storage-bucket name-guessing
#       --buckets-max N  max bucket-name permutations to test          (default: 40)
#   -y, --yes         skip the authorization prompt
#   -h, --help
#
# Requires: subfinder, dnsx, httpx (ProjectDiscovery), jq, curl
# Optional: katana (better JS crawling), nuclei, subzy, jsubfinder, dig/host/nslookup (PTR)
#
# What's new in v7.0 (all passive/detection-only — no exploitation, no use of
# any discovered credential, no automated login attempts):
#   • ~25 additional secret-pattern signatures (cloud, payments, messaging, VCS)
#   • Shannon-entropy scan for generic/unlabeled high-entropy secrets in JS
#   • API-endpoint mining from JS (fetch/axios/XHR calls, route-like strings)
#   • GraphQL introspection-enabled check + Swagger/OpenAPI spec discovery
#   • Passive CORS misconfiguration check (reflected Origin + credentials)
#   • Public cloud-storage-bucket name-guessing (S3 / GCS / Azure Blob)
#   • Expanded exposed-file wordlist (IaC state, kube/CI configs, cloud creds)
#   • Findings are de-duplicated and triaged into a single CRITICAL FINDINGS
#     panel up front, ranked by severity, so the highest-signal items surface
#     first instead of being buried across a dozen tables ("smart" triage).
#
# Only run against assets you own or are explicitly authorized to test.
# This script only discovers and reports exposure — it never uses, replays,
# or acts on any secret/credential it finds.

set -uo pipefail

# ── Colors ────────────────────────────────────────────────────────────────────
if [[ -t 1 ]]; then
    CYAN=$'\033[1;36m'; GREEN=$'\033[1;32m'; YELLOW=$'\033[1;33m'; RED=$'\033[1;31m'
    MAGENTA=$'\033[1;35m'; BOLD=$'\033[1m'; DIM=$'\033[2m'; RESET=$'\033[0m'
    BLUE=$'\033[1;34m'; ORANGE=$'\033[38;5;208m'; TEAL=$'\033[38;5;37m'; VIOLET=$'\033[38;5;141m'
else
    CYAN=''; GREEN=''; YELLOW=''; RED=''; MAGENTA=''; BOLD=''; DIM=''; RESET=''
    BLUE=''; ORANGE=''; TEAL=''; VIOLET=''
fi

have() { command -v "$1" >/dev/null 2>&1; }
info() { printf '%s›%s %s\n' "$CYAN"   "$RESET" "$*"; }
ok()   { printf '%s✓%s %s\n' "$GREEN"  "$RESET" "$*"; }
warn() { printf '%s!%s %s\n' "$YELLOW" "$RESET" "$*" >&2; }
die()  { printf '%s✗%s %s\n' "$RED"    "$RESET" "$*" >&2; exit 1; }
none_line() { printf '%s  ✓ none%s\n' "$DIM" "$RESET"; }
usage(){ sed -n '2,24p' "$0" | sed 's/^# \{0,1\}//'; }

COLS=$(tput cols 2>/dev/null || echo 100); (( COLS > 120 )) && COLS=120; (( COLS < 60 )) && COLS=60
rule() { # rule "color" "Title" "right-hand note"
    local t=" $2 " n="${3:-}" fill
    fill=$(( COLS - ${#t} - ${#n} - 4 )); (( fill < 3 )) && fill=3
    printf '\n%s──%s%s%s%s%s %s%s\n' "$1" "$BOLD" "$t" "$RESET" "$DIM" "$(printf '%*s' "$fill" '' | tr ' ' '─')" "$n" "$RESET"
}

if   have gcolumn; then COL=gcolumn
elif have column;  then COL=column
else COL=''; fi
tabulate() { if [[ -n $COL ]]; then "$COL" -t -s $'\t'; else sed $'s/\t/   /g'; fi; }

# ── Args ──────────────────────────────────────────────────────────────────────
DOMAIN=""; RATE=150; FAST=0; JS_ON=1; ASSUME_YES=0
JS_HOSTS_CAP=40; JS_MAX=60; SOURCEMAPS_ON=1
ENTROPY_ON=1; ENDPOINTS_ON=1
PTR_ON=1; PTR_MAX=150
DEEP_ON=1; DEEP_HOSTS_CAP=30
BYPASS_ON=1; BYPASS_MAX=25
IDB_ON=1; IDB_MAX=40
CORS_ON=1
API_ON=1
BUCKETS_ON=1; BUCKETS_MAX=40
while (( $# )); do
    case "$1" in
        -r|--rate)        RATE="${2:?missing value for $1}"; shift 2 ;;
        --fast)           FAST=1; shift ;;
        --no-js)          JS_ON=0; shift ;;
        --js-hosts)       JS_HOSTS_CAP="${2:?missing value for $1}"; shift 2 ;;
        --js-max)         JS_MAX="${2:?missing value for $1}"; shift 2 ;;
        --no-sourcemaps)  SOURCEMAPS_ON=0; shift ;;
        --no-entropy)     ENTROPY_ON=0; shift ;;
        --no-endpoints)   ENDPOINTS_ON=0; shift ;;
        --no-ptr)         PTR_ON=0; shift ;;
        --ptr-max)        PTR_MAX="${2:?missing value for $1}"; shift 2 ;;
        --no-deep)        DEEP_ON=0; shift ;;
        --deep-hosts)     DEEP_HOSTS_CAP="${2:?missing value for $1}"; shift 2 ;;
        --no-bypass)      BYPASS_ON=0; shift ;;
        --bypass-max)     BYPASS_MAX="${2:?missing value for $1}"; shift 2 ;;
        --no-idb)         IDB_ON=0; shift ;;
        --idb-max)        IDB_MAX="${2:?missing value for $1}"; shift 2 ;;
        --no-cors)        CORS_ON=0; shift ;;
        --no-api)         API_ON=0; shift ;;
        --no-buckets)     BUCKETS_ON=0; shift ;;
        --buckets-max)    BUCKETS_MAX="${2:?missing value for $1}"; shift 2 ;;
        -y|--yes)         ASSUME_YES=1; shift ;;
        -h|--help)        usage; exit 0 ;;
        -*)               die "unknown option: $1 (see --help)" ;;
        *)                DOMAIN="$1"; shift ;;
    esac
done
[[ $RATE           =~ ^[0-9]+$ ]] || die "--rate must be a number"
[[ $JS_HOSTS_CAP   =~ ^[0-9]+$ ]] || die "--js-hosts must be a number"
[[ $JS_MAX         =~ ^[0-9]+$ ]] || die "--js-max must be a number"
[[ $PTR_MAX        =~ ^[0-9]+$ ]] || die "--ptr-max must be a number"
[[ $DEEP_HOSTS_CAP =~ ^[0-9]+$ ]] || die "--deep-hosts must be a number"
[[ $BYPASS_MAX     =~ ^[0-9]+$ ]] || die "--bypass-max must be a number"
[[ $IDB_MAX        =~ ^[0-9]+$ ]] || die "--idb-max must be a number"
[[ $BUCKETS_MAX    =~ ^[0-9]+$ ]] || die "--buckets-max must be a number"

printf '%s' "$CYAN"
cat <<'EOF'
╭──────────────────────────────────────────────────────────────────────╮
│                     D E E P   R E C O N   v7.0                       │
│  hot subs · origins · takeovers · header leaks · smart secret triage │
╰──────────────────────────────────────────────────────────────────────╯
EOF
printf '%s\n' "$RESET"

# ── Target ────────────────────────────────────────────────────────────────────
DOMAIN_RE='^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$'
while true; do
    if [[ -z $DOMAIN ]]; then
        [[ -t 0 ]] || die "no domain given and stdin is not a terminal"
        read -r -p "${YELLOW}Target domain: ${RESET}" DOMAIN
    fi
    DOMAIN="$(printf '%s' "$DOMAIN" | tr '[:upper:]' '[:lower:]' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
    DOMAIN="${DOMAIN#http://}"; DOMAIN="${DOMAIN#https://}"; DOMAIN="${DOMAIN%%/*}"; DOMAIN="${DOMAIN%%:*}"
    [[ -z $DOMAIN ]] && { warn "empty input"; continue; }
    [[ $DOMAIN =~ $DOMAIN_RE ]] && break
    warn "invalid domain: $DOMAIN"; DOMAIN=""
done
if (( ! ASSUME_YES )) && [[ -t 0 ]]; then
    read -r -p "${YELLOW}Authorized to test ${DOMAIN}? [y/N] ${RESET}" ans
    [[ $ans =~ ^[Yy] ]] || die "aborted"
fi

WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
RAW="$WORK/hosts.jsonl"; JSON="$WORK/hosts.json"
: > "$WORK/critical.tsv"   # sev\tcategory\tsource\tdetail  (populated throughout)
crit() { printf '%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$4" >> "$WORK/critical.tsv"; }

# ── Tool check ────────────────────────────────────────────────────────────────
missing=0
for t in subfinder dnsx jq curl; do have "$t" || { warn "required tool missing: $t"; missing=1; }; done
is_pd_httpx() {
    local out; out="$("$1" -version 2>&1; "$1" -h 2>&1)"
    [[ $out == *[Pp]roject[Dd]iscovery* || $out == *"Current Version"* ]]
}
HTTPX=""
for c in "${HTTPX_BIN:-}" "$(command -v httpx 2>/dev/null)" "$HOME/go/bin/httpx" "$HOME/.pdtm/go/bin/httpx" /opt/homebrew/bin/httpx /usr/local/bin/httpx; do
    [[ -n $c && -x $c ]] && is_pd_httpx "$c" && { HTTPX="$c"; break; }
done
if [[ -z $HTTPX ]]; then
    warn "ProjectDiscovery httpx not found (PATH 'httpx' is probably the Python one)"
    warn "go install github.com/projectdiscovery/httpx/cmd/httpx@latest  →  HTTPX_BIN=\$HOME/go/bin/httpx ./recon.sh"
    missing=1
fi
(( missing )) && exit 1
printf '%soptional:%s' "$DIM" "$RESET"
for t in katana nuclei subzy jsubfinder python3 awk; do
    if have "$t"; then printf ' %s%s%s' "$GREEN" "$t" "$RESET"; else printf ' %s%s✗%s' "$DIM" "$t" "$RESET"; fi
done
echo; echo

# ── Pipeline ──────────────────────────────────────────────────────────────────
SECONDS=0
SF_ARGS=(-d "$DOMAIN" -silent); (( FAST )) || SF_ARGS+=(-all)

info "subfinder   enumerating subdomains…"
{ echo "$DOMAIN"; subfinder "${SF_ARGS[@]}" 2>/dev/null; } | sort -u > "$WORK/subs.txt"
N1=$(wc -l < "$WORK/subs.txt" | tr -d ' ')

info "dnsx        resolving ${N1} candidates…"
dnsx -l "$WORK/subs.txt" -silent -retry 3 -wd "$DOMAIN" 2>/dev/null | sort -u > "$WORK/resolved.txt"
[[ -s $WORK/resolved.txt ]] || cp "$WORK/subs.txt" "$WORK/resolved.txt"
N2=$(wc -l < "$WORK/resolved.txt" | tr -d ' ')

info "httpx       probing ${N2} hosts…"
"$HTTPX" -l "$WORK/resolved.txt" -silent -rl "$RATE" \
      -status-code -content-length -title -tech-detect \
      -ip -cname -cdn -asn -favicon -jarm -tls-grab -irh \
      -json -o "$RAW" >/dev/null 2>&1

[[ -s $RAW ]] || { warn "no live hosts found"; exit 0; }
jq -s '.' "$RAW" > "$JSON" || die "could not parse httpx output"
ok "${N1} found → ${N2} resolved → $(jq length "$JSON") live  ${DIM}(${SECONDS}s)${RESET}"

# ════════════════════════════════════════════════════════════════════════════
#  REVERSE DNS (PTR) — origin/neighbor intel + hidden hostnames
# ════════════════════════════════════════════════════════════════════════════
: > "$WORK/ptr.tsv"
PTR_NEW=0; PTR_OTHER=0; PTR_RESOLVED=0
if (( PTR_ON )); then
    if have dig || have host || have nslookup; then
        ptr_lookup() { # ptr_lookup ip -> prints "ip<TAB>hostname" if a PTR exists
            local ip="$1" ans=""
            if have dig; then
                ans="$(dig +short +time=2 +tries=1 -x "$ip" 2>/dev/null | head -n1)"
            elif have host; then
                ans="$(host -W 2 "$ip" 2>/dev/null | awk '/pointer/{print $NF}' | head -n1)"
            elif have nslookup; then
                ans="$(nslookup "$ip" 2>/dev/null | awk -F'= ' '/name = /{print $2}' | head -n1)"
            fi
            ans="${ans%.}"
            [[ -n $ans ]] && printf '%s\t%s\n' "$ip" "$ans"
        }

        jq -r '.[].a[]?' "$JSON" | sort -u | head -n "$PTR_MAX" > "$WORK/ips.txt"
        N_IP=$(wc -l < "$WORK/ips.txt" | tr -d ' ')
        info "reverse-DNS   PTR-resolving ${N_IP} IP(s)…"
        while IFS= read -r ip; do ptr_lookup "$ip"; done < "$WORK/ips.txt" > "$WORK/ptr.tsv"
        PTR_RESOLVED=$(wc -l < "$WORK/ptr.tsv" | tr -d ' ')

        # classify each PTR hostname: same domain / generic cloud rDNS / unrelated org
        CLOUD_PTR_RE='^(ec2-|ip-)[0-9]+[-.][0-9]+[-.][0-9]+[-.][0-9]+\.|\.compute(-[0-9]+)?\.amazonaws\.com$|\.compute\.internal$|\.bc\.googleusercontent\.com$|\.cloudapp\.(azure\.com|net)$|\.azure\.com$|\.ovh\.net$|\.linode\.com$|\.digitalocean\.com$|\.akamai(technologies\.com|edge\.net)$|\.fastly\.net$|\.cloudflare\.com$|^[0-9]+-[0-9]+-[0-9]+-[0-9]+\.'
        : > "$WORK/ptr_classified.tsv"; : > "$WORK/ptr_new_hosts.txt"
        dlc="$(printf '%s' "$DOMAIN" | tr 'A-Z' 'a-z')"
        while IFS=$'\t' read -r ip host_; do
            hlc="$(printf '%s' "$host_" | tr 'A-Z' 'a-z')"
            if [[ $hlc == "$dlc" || $hlc == *".$dlc" ]]; then
                note="target domain"
                if ! grep -qxiF "$hlc" "$WORK/subs.txt" 2>/dev/null; then
                    echo "$hlc" >> "$WORK/ptr_new_hosts.txt"; note="target domain · NEW via PTR"
                fi
            elif printf '%s' "$hlc" | grep -Eq "$CLOUD_PTR_RE"; then
                note="cloud/ISP default rDNS"
            else
                note="other org — shared host / neighbor"; PTR_OTHER=$((PTR_OTHER + 1))
            fi
            printf '%s\t%s\t%s\n' "$ip" "$host_" "$note" >> "$WORK/ptr_classified.tsv"
        done < "$WORK/ptr.tsv"

        sort -u "$WORK/ptr_new_hosts.txt" -o "$WORK/ptr_new_hosts.txt" 2>/dev/null || true
        PTR_NEW=0; [[ -s $WORK/ptr_new_hosts.txt ]] && PTR_NEW=$(wc -l < "$WORK/ptr_new_hosts.txt" | tr -d ' ')

        if (( PTR_NEW > 0 )); then
            info "re-probing ${PTR_NEW} hidden host(s) surfaced by PTR…"
            "$HTTPX" -l "$WORK/ptr_new_hosts.txt" -silent -rl "$RATE" \
                  -status-code -content-length -title -tech-detect \
                  -ip -cname -cdn -asn -favicon -jarm -tls-grab -irh \
                  -json -o "$WORK/ptr_raw.jsonl" >/dev/null 2>&1
            if [[ -s $WORK/ptr_raw.jsonl ]]; then
                jq -s '.' "$WORK/ptr_raw.jsonl" > "$WORK/ptr_hosts.json"
                jq -s 'add | unique_by(.input)' "$JSON" "$WORK/ptr_hosts.json" > "$WORK/merged.json" \
                    && mv "$WORK/merged.json" "$JSON"
                ok "+$(jq length "$WORK/ptr_hosts.json") new live host(s) found only via PTR → $(jq length "$JSON") live total"
                crit "medium" "hidden-host" "PTR" "$PTR_NEW hidden host(s) only discoverable via reverse DNS"
            fi
        fi
    else
        warn "no dig/host/nslookup found — skipping PTR discovery"
    fi
fi

jq -r '.[].input' "$JSON" | sort -u > "$WORK/hosts.txt"
jq -r '.[].url'   "$JSON" | sort -u > "$WORK/urls.txt"

# ════════════════════════════════════════════════════════════════════════════
#  DEEP HIDDEN — exposed files, Wayback history, DNS TXT intel (own colors)
# ════════════════════════════════════════════════════════════════════════════
: > "$WORK/deep_files.txt"; : > "$WORK/wayback_interesting.txt"; : > "$WORK/wayback_forgotten.txt"
: > "$WORK/txt_interesting.txt"
if (( DEEP_ON )); then
    rule "$BLUE" "DEEP HIDDEN — files · history · DNS text records" ""

    # ── 1. Exposed sensitive files / backups / dotfiles (own color: BLUE) ──────
    info "probing ${DEEP_HOSTS_CAP} host(s) for exposed backups / dotfiles / debug endpoints…"
    SENSITIVE_PATHS=(
        /.git/HEAD /.git/config /.git/index /.svn/entries /.DS_Store /.hg/dirstate
        /.env /.env.bak /.env.local /.env.production /.env.development
        /config.php.bak /config.php~ /config.php.old
        /wp-config.php.bak /wp-config.php~ /web.config.bak
        /docker-compose.yml /docker-compose.override.yml /Dockerfile /.dockerenv
        /.aws/credentials /.aws/config /.azure/credentials /.boto /.netrc
        /.ssh/id_rsa /.ssh/id_ed25519 /.htpasswd /.htaccess
        /backup.zip /backup.sql /backup.tar.gz /dump.sql /db.sql /database.sql
        /actuator/env /actuator/heapdump /actuator/configprops /actuator/mappings
        /phpinfo.php /server-status /server-info
        /.idea/workspace.xml /.vscode/sftp.json /debug.log /error_log
        /.well-known/security.txt
        /terraform.tfstate /terraform.tfstate.backup /.terraform/terraform.tfstate
        /ansible.cfg /inventory.ini /id_rsa.pub
        /.kube/config /kubeconfig /kube-config.yaml
        /.github/workflows/deploy.yml /.gitlab-ci.yml /.circleci/config.yml
        /composer.json /composer.lock /package-lock.json /yarn.lock
        /credentials.json /secrets.json /secrets.yml /secrets.yaml /config.yml.bak
        /.npmrc /.pypirc /.docker/config.json
        /graphql /graphiql /playground /swagger.json /swagger.yaml /openapi.json
        /api-docs /v2/api-docs /.well-known/openid-configuration
    )
    : > "$WORK/deep_candidates.txt"
    head -n "$DEEP_HOSTS_CAP" "$WORK/urls.txt" | while IFS= read -r root; do
        for p in "${SENSITIVE_PATHS[@]}"; do printf '%s%s\n' "$root" "$p"; done
    done > "$WORK/deep_candidates.txt"
    "$HTTPX" -l "$WORK/deep_candidates.txt" -silent -rl "$RATE" -mc 200 -content-length -title 2>/dev/null \
        > "$WORK/deep_files.txt" || true
    N_DEEP=0; [[ -s $WORK/deep_files.txt ]] && N_DEEP=$(wc -l < "$WORK/deep_files.txt" | tr -d ' ')
    rule "$BLUE" "Exposed files / backups / dotfiles (200 OK)" "$N_DEEP"
    if (( N_DEEP > 0 )); then
        sed 's/^/  /' "$WORK/deep_files.txt"
        # anything matching these is near-certainly severe if it's a real 200 (not a soft-404)
        grep -Ei '\.(git/(HEAD|config|index)|env|aws/credentials|ssh/id_rsa|tfstate|kube/config|htpasswd|git-credentials)|secrets\.(json|ya?ml)|credentials\.json' \
            "$WORK/deep_files.txt" | while IFS= read -r line; do
            crit "critical" "exposed-file" "deep-probe" "$(printf '%s' "$line" | cut -c1-120)"
        done
    else
        none_line
    fi
    printf '%s  note: a 200 here can be a soft-404 (custom not-found page) — open the URL to confirm.%s\n' "$DIM" "$RESET"

    # ── 2. Wayback Machine historical URLs (own color: ORANGE) ─────────────────
    if have curl; then
        info "wayback machine   pulling historical URLs for *.${DOMAIN}…"
        {
            curl -s -m 20 "http://web.archive.org/cdx/search/cdx?url=*.${DOMAIN}/*&output=text&fl=original&collapse=urlkey&limit=5000" 2>/dev/null
            curl -s -m 20 "http://web.archive.org/cdx/search/cdx?url=${DOMAIN}/*&output=text&fl=original&collapse=urlkey&limit=2000"   2>/dev/null
        } | sort -u > "$WORK/wayback_all.txt"
        N_WB=0; [[ -s $WORK/wayback_all.txt ]] && N_WB=$(wc -l < "$WORK/wayback_all.txt" | tr -d ' ')

        if (( N_WB > 0 )); then
            WB_INTERESTING_RE='\.(sql|zip|bak|tar|gz|rar|7z|env|git|log|conf|pem|key|sqlite|tfstate|json)(\?|$)|/(admin|backup|debug|internal|swagger|actuator|wp-admin|phpmyadmin|server-status|graphql|\.well-known)(/|$|\?)|password|secret|token|api[_-]?key'
            grep -Ei "$WB_INTERESTING_RE" "$WORK/wayback_all.txt" | sort -u | head -n 40 > "$WORK/wayback_interesting.txt" || true

            awk -F/ '{print $3}' "$WORK/wayback_all.txt" | sed -E 's/:[0-9]+$//' \
                | tr 'A-Z' 'a-z' | grep -Ei "(^|\\.)$( printf '%s' "$DOMAIN" | sed 's/\./\\./g')\$" \
                | sort -u > "$WORK/wayback_hosts_lc.txt" || true
            tr 'A-Z' 'a-z' < "$WORK/hosts.txt" | sort -u > "$WORK/hosts_lc.txt"
            comm -23 "$WORK/wayback_hosts_lc.txt" "$WORK/hosts_lc.txt" 2>/dev/null \
                | head -n 25 > "$WORK/wayback_forgotten.txt" || true
        fi
        N_WBI=0; [[ -s $WORK/wayback_interesting.txt ]] && N_WBI=$(wc -l < "$WORK/wayback_interesting.txt" | tr -d ' ')
        N_WBF=0; [[ -s $WORK/wayback_forgotten.txt   ]] && N_WBF=$(wc -l < "$WORK/wayback_forgotten.txt"   | tr -d ' ')

        rule "$ORANGE" "Wayback Machine — sensitive-looking historical URLs" "$N_WBI"
        if (( N_WBI > 0 )); then sed 's/^/  /' "$WORK/wayback_interesting.txt"; else none_line; fi

        rule "$ORANGE" "Wayback Machine — forgotten subdomains (seen before, not live now)" "$N_WBF"
        if (( N_WBF > 0 )); then sed 's/^/  /' "$WORK/wayback_forgotten.txt"; else none_line; fi
        printf '%s  note: archive.org access requires outbound internet — empty results may just mean no connectivity.%s\n' "$DIM" "$RESET"
    fi

    # ── 3. DNS TXT record mining (own color: TEAL) ──────────────────────────────
    if have dnsx; then
        info "dnsx   pulling TXT records…"
        : > "$WORK/txt_all.txt"
        echo "$DOMAIN" | dnsx -txt -silent -resp 2>/dev/null >> "$WORK/txt_all.txt" || true
        head -n 50 "$WORK/hosts.txt" | dnsx -txt -silent -resp 2>/dev/null >> "$WORK/txt_all.txt" || true
        sort -u -o "$WORK/txt_all.txt" "$WORK/txt_all.txt" 2>/dev/null || true

        TXT_INTERESTING_RE='verification|spf1|_dmarc|dkim|secret|token|[-_]key'
        grep -Ei "$TXT_INTERESTING_RE" "$WORK/txt_all.txt" 2>/dev/null | sort -u | head -n 30 \
            > "$WORK/txt_interesting.txt" || true
        N_TXT=0; [[ -s $WORK/txt_interesting.txt ]] && N_TXT=$(wc -l < "$WORK/txt_interesting.txt" | tr -d ' ')
        rule "$TEAL" "DNS TXT records — SaaS vendors, SPF/DMARC, verification tokens" "$N_TXT"
        if (( N_TXT > 0 )); then sed 's/^/  /' "$WORK/txt_interesting.txt"; else none_line; fi
        printf '%s  note: TXT output format varies by dnsx version — check `dnsx -h` if this looks empty/garbled.%s\n' "$DIM" "$RESET"
    else
        warn "dnsx TXT lookup skipped (dnsx not found — unexpected, since it's a required tool)"
    fi
fi

# ── jq toolkit (for the HTTP-layer findings) ──────────────────────────────────
HOT_WORDS='dev|qa|staging|stage|test|sandbox|admin|internal|corp|vpn|git|jenkins|grafana|kibana|jira|gitlab|dashboard|portal|sonar|nexus|artifactory|backup|old|legacy|beta|preprod|uat|stg|demo|ops|ci|cd|build|deploy|monitor|metrics|debug|trace'
HOT_RE="(^|[.-])(${HOT_WORDS})[0-9]*(\$|[.-])"
TAKEOVER_RE='amazonaws\.com|cloudfront\.net|herokuapp|herokudns|github\.io|azurewebsites|cloudapp|trafficmanager|statuspage|readme\.io|surge\.sh|bitbucket\.io|zendesk|freshdesk|wordpress\.com|pantheonsite|wpengine|netlify|fastly|ghost\.io|shopify|helpscout|helpjuice|unbouncepages|socketlabs|inforumail'
LEAK_RE='x_powered_by|x_backend|x_debug|x_real_ip|x_forwarded|x_aspnet|x_runtime|x_generator|x_served_by|x_envoy|via'
INTERESTING_RE='Jenkins|Grafana|GitLab|Jira|Kibana|Sonar|Nexus|Artifactory|Prometheus|Splunk|phpMyAdmin|Tomcat'

JQLIB='
def trunc(n): if length > n then .[0:n-1] + "…" else . end;
def s:  if . == null or . == "" then "-" else tostring end;
def j:  if . == null then "-" elif type == "array" then (if length == 0 then "-" else join(",") end) else tostring end;
def ja: (.jarm // .jarm_hash);
def hot: (.input != $d) and (.input | rtrimstr("." + $d) | test($re; "i"));
def cdnname: (.cdn_name // (if .cdn == true then "cdn" else null end));
def leak: (.header // {}) | to_entries[]
          | select((.key | test($lk; "i")) or ((.key | test("^server$"; "i")) and (.value | tostring | test("[0-9]"))));
def tkn: (.cname // []) | map(select(test($tk; "i"))) | length > 0;
def waf_name:
  (.cdn_name // .cdn // null) as $c
  | if ($c != null and ($c | tostring | test("cloudflare|akamai|imperva|incapsula|sucuri|f5|fortinet|barracuda|stackpath|radware|distil|edgecast";"i")))
    then ($c | tostring)
    elif ((.header // {}) | to_entries | any(.key | test("^(cf-ray|x-sucuri-id|x-iinfo|x-akamai-transformed)$";"i")))
    then "header-signature"
    else null end;
def is_waf: (waf_name) != null;
'
jqq() {
    jq -r --arg d "$DOMAIN" --arg re "$HOT_RE" --arg tk "$TAKEOVER_RE" \
          --arg lk "$LEAK_RE" --arg it "$INTERESTING_RE" "$JQLIB $1" "$JSON"
}

style() {
    awk -v flags="$1" -v D="$DIM" -v R="$RED" -v G="$GREEN" -v C="$CYAN" -v Y="$YELLOW" -v Z="$RESET" '
    NR == 1 { print D $0 Z; next }
    index(flags, "h") && $1 == "▲" { print R $0 Z; next }
    index(flags, "s") && match($0, / [1-5][0-9][0-9] /) {
        st = substr($0, RSTART + 1, 3); c = G
        if (st >= 300) c = C; if (st >= 400) c = Y; if (st >= 500) c = R
        print substr($0, 1, RSTART) c st Z substr($0, RSTART + 4); next }
    { print }'
}

table() { # table "Title" "COL1|COL2" 'jq filter' [style-flags]
    local rows n; rows="$(jqq "$3")"
    if [[ -z $rows ]]; then rule "$YELLOW" "$1" "0"; none_line; return; fi
    n=$(printf '%s\n' "$rows" | wc -l | tr -d ' ')
    rule "$YELLOW" "$1" "$n"
    { printf '%s\n' "$2" | tr '|' '\t'; printf '%s\n' "$rows"; } | tabulate | style "${4:-}" | sed 's/^/  /'
}

rawtable() { # rawtable "Title" "COL1|COL2" file.tsv
    local n=0; [[ -s $3 ]] && n=$(wc -l < "$3" | tr -d ' ')
    rule "$YELLOW" "$1" "$n"
    if (( n == 0 )); then none_line; return; fi
    { printf '%s\n' "$2" | tr '|' '\t'; cat "$3"; } | tabulate | style h | sed 's/^/  /'
}

# ════════════════════════════════════════════════════════════════════════════
#  JS DISCOVERY & SMART SECRET MINING
# ════════════════════════════════════════════════════════════════════════════
if (( JS_ON )); then
    rule "$MAGENTA" "JS DISCOVERY" ""

    resolve_url() { # resolve_url base_page_url src_attr
        local base="$1" src="$2" scheme host dir
        case "$src" in
            http://*|https://*) printf '%s\n' "$src" ;;
            //*)                 printf 'https:%s\n' "$src" ;;
            /*)                  scheme="${base%%://*}"; host="${base#*://}"; host="${host%%/*}"
                                 printf '%s://%s%s\n' "$scheme" "$host" "$src" ;;
            data:*|javascript:*|\#*) : ;;  # skip inline/non-fetchable refs
            *)                   dir="${base%/*}"; printf '%s/%s\n' "$dir" "$src" ;;
        esac
    }

    extract_js_from_html() { # prints resolved absolute JS URLs found in one page
        local url="$1" body
        body="$(curl -ks -m 8 --max-redirs 2 -L -A 'Mozilla/5.0 (reconbot)' "$url" 2>/dev/null)"
        [[ -z $body ]] && return
        {
            printf '%s' "$body" | grep -Eo 'src="[^"]+"'  | sed -E 's/^src="//; s/"$//'
            printf '%s' "$body" | grep -Eo "src='[^']+'" | sed -E "s/^src='//; s/'\$//"
        } | while IFS= read -r src; do resolve_url "$url" "$src"; done
    }

    : > "$WORK/js_raw.txt"

    if have katana; then
        info "katana      crawling live hosts for JS/map files…"
        # flag names vary across katana releases — check `katana -h` if this errors out
        katana -list "$WORK/urls.txt" -silent -jc -d 2 -em js,mjs,map -timeout 8 -c 20 \
            2>/dev/null >> "$WORK/js_raw.txt" || true
    fi

    info "curl        pulling <script> tags from up to ${JS_HOSTS_CAP} live pages…"
    sort -u "$WORK/urls.txt" | head -n "$JS_HOSTS_CAP" | while IFS= read -r u; do
        extract_js_from_html "$u"
    done >> "$WORK/js_raw.txt"

    grep -Ei '\.(js|mjs)(\?|#|$)' "$WORK/js_raw.txt" 2>/dev/null \
        | sed -E 's/[[:space:]]+$//' | sort -u | head -n "$JS_MAX" > "$WORK/js_urls.txt" || true
    N_JS=0; [[ -s $WORK/js_urls.txt ]] && N_JS=$(wc -l < "$WORK/js_urls.txt" | tr -d ' ')
    ok "${N_JS} distinct JS file(s) queued for scanning"

    # ── Exposed source maps ────────────────────────────────────────────────────
    : > "$WORK/maps_live.txt"
    if (( SOURCEMAPS_ON )) && (( N_JS > 0 )); then
        info "checking for exposed .js.map source maps…"
        sed -E 's/[?#].*$//' "$WORK/js_urls.txt" | sed 's/$/.map/' | sort -u > "$WORK/map_candidates.txt"
        "$HTTPX" -l "$WORK/map_candidates.txt" -silent -mc 200 -content-length 2>/dev/null \
            > "$WORK/maps_live.txt" || true
        if [[ -s $WORK/maps_live.txt ]]; then
            crit "high" "source-map" "sourcemaps" "$(wc -l < "$WORK/maps_live.txt" | tr -d ' ') exposed .js.map file(s) can reconstruct original source"
        fi
    fi

    # ── Native secret / sensitive-content patterns (no extra deps needed) ──────
    # Expanded signature library: cloud, payments, messaging/comms, VCS, generic KV.
    PAT_LABELS=(); PAT_REGEX=(); PAT_SEV=()
    add_pat() { PAT_LABELS+=("$1"); PAT_REGEX+=("$2"); PAT_SEV+=("${3:-high}"); }
    # — cloud providers —
    add_pat "AWS Access Key"            'AKIA[0-9A-Z]{16}'                                   critical
    add_pat "AWS Secret Key (labeled)"  "(aws_secret_access_key|aws_secret_key)[[:space:]]{0,3}[:=][[:space:]]{0,3}[\"']?[A-Za-z0-9/+=]{30,}" critical
    add_pat "GCP Service Account JSON"  '"type"[[:space:]]*:[[:space:]]*"service_account"'    critical
    add_pat "Google API Key"            'AIza[0-9A-Za-z_-]{35}'                               critical
    add_pat "Azure Storage Key"         'DefaultEndpointsProtocol=https?;AccountName=[^;]+;AccountKey=[A-Za-z0-9+/=]{20,}' critical
    add_pat "Firebase config"           'firebaseio\.com'                                     medium
    add_pat "S3 bucket reference"       's3\.amazonaws\.com|s3://|s3-[a-z0-9-]+\.amazonaws\.com' low
    add_pat "GCS bucket reference"      'storage\.googleapis\.com|gs://'                       low
    # — VCS / CI —
    add_pat "GitHub Token"              'gh[pousr]_[0-9A-Za-z]{30,}'                          critical
    add_pat "GitLab Token"              'glpat-[0-9A-Za-z_-]{20,}'                             critical
    add_pat "npm Token"                 'npm_[A-Za-z0-9]{36}'                                  critical
    # — payments —
    add_pat "Stripe Live Key"           '[sp]k_live_[0-9a-zA-Z]{20,}'                          critical
    add_pat "PayPal/Braintree Token"    'access_token\$production\$[0-9a-z]{16}\$[0-9a-f]{32}' critical
    add_pat "Square Access Token"       'sq0(atp|csp)-[0-9A-Za-z_-]{22,43}'                     critical
    # — messaging / comms —
    add_pat "Slack Token"               'xox[baprs]-[0-9A-Za-z-]{10,}'                         critical
    add_pat "Slack Webhook URL"         'hooks\.slack\.com/services/T[0-9A-Za-z_]+/B[0-9A-Za-z_]+/[0-9A-Za-z_]+' high
    add_pat "Twilio API Key"            'SK[0-9a-fA-F]{32}'                                     critical
    add_pat "SendGrid API Key"          'SG\.[0-9A-Za-z_-]{22}\.[0-9A-Za-z_-]{43}'              critical
    add_pat "Mailgun API Key"           'key-[0-9a-f]{32}'                                      high
    # — generic / crypto material —
    add_pat "Private Key Block"         '-----BEGIN [A-Z ]*PRIVATE KEY-----'                   critical
    add_pat "JWT"                       'eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.'           medium
    add_pat "Hardcoded secret/token"    "(secret|password|passwd|apikey|api_key|api-key|token)[[:space:]]{0,3}[:=][[:space:]]{0,3}[\"']?[A-Za-z0-9/+_.-]{6,}" high
    add_pat "Internal/corp domain"      '\.(internal|corp)\.[a-z]{2,}'                          low
    add_pat "Basic-auth in URL"         'https?://[^/@[:space:]]+:[^/@[:space:]]+@'             high
    add_pat "DB connection string"      'mongodb(\+srv)?://|postgres(ql)?://|mysql://|redis://' critical
    add_pat "Sensitive path reference"  '/graphql|/swagger|/\.env|/actuator'                    low

    scan_js_file() {
        local url="$1" body i label re hit sev
        body="$(curl -ks -m 10 --max-redirs 2 -L -A 'Mozilla/5.0 (reconbot)' "$url" 2>/dev/null | head -c 2000000)"
        [[ -z $body ]] && return
        for i in "${!PAT_LABELS[@]}"; do
            label="${PAT_LABELS[$i]}"; re="${PAT_REGEX[$i]}"; sev="${PAT_SEV[$i]}"
            hit="$(printf '%s' "$body" | grep -Eio -- "$re" | sort -u | head -n 2)"
            [[ -z $hit ]] && continue
            while IFS= read -r h; do
                local short; short="$(printf '%s' "$h" | tr -d '\r\n' | cut -c1-70)"
                printf '%s\t%s\t%s\t%s\n' "$url" "$label" "$short" "$sev"
                if [[ $sev == critical || $sev == high ]]; then
                    crit "$sev" "js-secret" "$url" "$label: $short"
                fi
            done <<< "$hit"
        done
        # stash body for endpoint-mining / entropy passes, keyed by a safe filename
        if (( ENDPOINTS_ON )) || (( ENTROPY_ON )); then
            printf '%s' "$body" > "$WORK/jsbody_$(printf '%s' "$url" | md5sum 2>/dev/null | cut -c1-16 || echo rand$RANDOM).js" 2>/dev/null || true
        fi
    }

    : > "$WORK/js_findings_raw.tsv"
    if (( N_JS > 0 )); then
        info "scanning ${N_JS} JS file(s) for secrets & sensitive references…"
        mkdir -p "$WORK/jsbodies"
        while IFS= read -r u; do scan_js_file "$u"; done < "$WORK/js_urls.txt" >> "$WORK/js_findings_raw.tsv"
        mv "$WORK"/jsbody_*.js "$WORK/jsbodies/" 2>/dev/null || true
    fi
    # de-dupe findings (same label+match seen across many files is still 1 line of signal,
    # but we keep the first file reference so it's still actionable) and sort by severity
    if [[ -s $WORK/js_findings_raw.tsv ]]; then
        awk -F'\t' '!seen[$2 FS $3]++' "$WORK/js_findings_raw.tsv" \
            | awk -F'\t' -v OFS='\t' '
                { rank["critical"]=0; rank["high"]=1; rank["medium"]=2; rank["low"]=3
                  print (rank[$4]+0), $1, $2, $3 }' \
            | sort -t$'\t' -k1,1n \
            | cut -f2- > "$WORK/js_findings.tsv"
    else
        : > "$WORK/js_findings.tsv"
    fi

    if have jsubfinder; then
        info "jsubfinder  running supplementary secret scan…"
        # flags vary by release — verify with: jsubfinder search -h
        jsout="$(jsubfinder search -f "$WORK/js_urls.txt" -S 2>/dev/null)"
        [[ -n $jsout ]] && printf '%s\n' "$jsout" | sed -E 's/^/jsubfinder\t-\t/' >> "$WORK/js_findings.tsv"
    fi

    # ── High-entropy generic-secret detector (catches unlabeled tokens the
    #    named-pattern list above would miss — API keys with no recognizable
    #    prefix, random session/signing secrets embedded in bundles, etc.) ──────
    : > "$WORK/js_entropy.tsv"
    if (( ENTROPY_ON )) && [[ -d $WORK/jsbodies ]] && have awk; then
        info "entropy scan   looking for unlabeled high-entropy strings in JS bundles…"
        # pull quoted/bare tokens of length 20-64 made of base64url-ish charset,
        # then score each with Shannon entropy; keep only the high-signal tail.
        for f in "$WORK/jsbodies"/*.js; do
            [[ -e $f ]] || continue
            grep -Eo '["'"'"'=:]([A-Za-z0-9_+/=-]{20,64})["'"'"',;)}]?' "$f" 2>/dev/null \
                | sed -E 's/^["'"'"'=:]//; s/["'"'"',;)}]?$//' \
                | sort -u | while IFS= read -r tok; do
                    [[ ${#tok} -lt 20 ]] && continue
                    ent=$(printf '%s' "$tok" | awk '
                        { n = length($0); if (n == 0) { print 0; exit }
                          for (i = 1; i <= n; i++) { c = substr($0, i, 1); cnt[c]++ }
                          e = 0
                          for (c in cnt) { p = cnt[c] / n; e -= p * log(p) / log(2) }
                          printf "%.2f", e }')
                    # entropy > ~4.0 bits/char over a 20+ char mixed-case/digit token is a strong
                    # generic-secret signal (typical English/code text sits well below this).
                    awk -v e="$ent" 'BEGIN{exit !(e+0 > 4.0)}' && \
                        printf '%s\t%s\t%s\n' "$(basename "$f")" "$tok" "$ent" >> "$WORK/js_entropy.tsv"
                done
        done
        sort -u -t$'\t' -k2,2 -o "$WORK/js_entropy.tsv" "$WORK/js_entropy.tsv" 2>/dev/null || true
        N_ENT=0; [[ -s $WORK/js_entropy.tsv ]] && N_ENT=$(wc -l < "$WORK/js_entropy.tsv" | tr -d ' ')
        if (( N_ENT > 0 )); then
            crit "medium" "js-entropy" "entropy-scan" "$N_ENT unlabeled high-entropy string(s) in JS — review manually, high false-positive rate"
        fi
    fi

    # ── API-endpoint mining from JS (fetch/axios/XHR calls + route-like
    #    string literals) — surfaces API surface that isn't linked anywhere ────
    : > "$WORK/js_endpoints.txt"
    if (( ENDPOINTS_ON )) && [[ -d $WORK/jsbodies ]]; then
        info "endpoint mining   extracting API paths referenced in JS…"
        for f in "$WORK/jsbodies"/*.js; do
            [[ -e $f ]] || continue
            grep -Eo "(fetch|axios\.(get|post|put|patch|delete)|\.open)\([\"'][^\"']+[\"']" "$f" 2>/dev/null \
                | grep -Eo "[\"'][^\"']+[\"']$" | tr -d "\"'"
            grep -Eo '"/(api|v[0-9]+|graphql|internal|admin)[a-zA-Z0-9/_-]*"' "$f" 2>/dev/null | tr -d '"'
        done | sort -u | grep -Ev '^\s*$' | head -n 300 > "$WORK/js_endpoints.txt" || true
        N_EP=0; [[ -s $WORK/js_endpoints.txt ]] && N_EP=$(wc -l < "$WORK/js_endpoints.txt" | tr -d ' ')
        if (( N_EP > 0 )); then
            # flag the ones that look admin/internal as worth a second look
            grep -Ei '/(admin|internal|debug|private|staff|backoffice)' "$WORK/js_endpoints.txt" | head -n 20 \
                > "$WORK/js_endpoints_hot.txt" || true
            if [[ -s $WORK/js_endpoints_hot.txt ]]; then
                crit "medium" "js-endpoint" "endpoint-mining" "$(wc -l < "$WORK/js_endpoints_hot.txt" | tr -d ' ') admin/internal-looking API path(s) referenced only in JS"
            fi
        fi
    fi
    rm -rf "$WORK/jsbodies" 2>/dev/null || true
fi

# ════════════════════════════════════════════════════════════════════════════
#  API SURFACE — GraphQL introspection + Swagger/OpenAPI discovery
#  (detection only: sends a standard introspection query / fetches a spec that
#   the server already serves publicly — no fuzzing, no mutation execution)
# ════════════════════════════════════════════════════════════════════════════
: > "$WORK/graphql_open.txt"; : > "$WORK/openapi_found.txt"
N_GQL=0; N_OAPI=0
if (( API_ON )); then
    GQL_CANDIDATES=(/graphql /api/graphql /graphiql /v1/graphql /gql)
    OAPI_CANDIDATES=(/swagger.json /swagger.yaml /v2/api-docs /v3/api-docs /openapi.json /openapi.yaml /api-docs)
    INTROSPECTION_Q='{"query":"query{__schema{queryType{name}}}"}'

    : > "$WORK/gql_candidates.txt"; : > "$WORK/oapi_candidates.txt"
    head -n "$DEEP_HOSTS_CAP" "$WORK/urls.txt" | while IFS= read -r root; do
        for p in "${GQL_CANDIDATES[@]}";  do printf '%s%s\n' "$root" "$p"; done >> "$WORK/gql_candidates.txt"
        for p in "${OAPI_CANDIDATES[@]}"; do printf '%s%s\n' "$root" "$p"; done >> "$WORK/oapi_candidates.txt"
    done

    if [[ -s $WORK/gql_candidates.txt ]]; then
        info "api surface   checking for GraphQL introspection enabled…"
        while IFS= read -r u; do
            resp="$(curl -ks -m 6 -X POST -H 'Content-Type: application/json' -d "$INTROSPECTION_Q" "$u" 2>/dev/null)"
            if printf '%s' "$resp" | grep -q '"queryType"'; then
                printf '%s\n' "$u" >> "$WORK/graphql_open.txt"
            fi
        done < "$WORK/gql_candidates.txt"
        sort -u -o "$WORK/graphql_open.txt" "$WORK/graphql_open.txt" 2>/dev/null || true
        N_GQL=0; [[ -s $WORK/graphql_open.txt ]] && N_GQL=$(wc -l < "$WORK/graphql_open.txt" | tr -d ' ')
        (( N_GQL > 0 )) && crit "high" "graphql" "introspection" "$N_GQL endpoint(s) with GraphQL introspection enabled — full schema is enumerable"
    fi

    if [[ -s $WORK/oapi_candidates.txt ]]; then
        info "api surface   checking for exposed Swagger / OpenAPI specs…"
        "$HTTPX" -l "$WORK/oapi_candidates.txt" -silent -mc 200 -content-length -match-regex '(swagger|openapi)' 2>/dev/null \
            > "$WORK/openapi_found.txt" || true
        N_OAPI=0; [[ -s $WORK/openapi_found.txt ]] && N_OAPI=$(wc -l < "$WORK/openapi_found.txt" | tr -d ' ')
        (( N_OAPI > 0 )) && crit "medium" "openapi" "spec-discovery" "$N_OAPI exposed Swagger/OpenAPI spec(s) — full API surface documented"
    fi
fi

# ════════════════════════════════════════════════════════════════════════════
#  CORS MISCONFIGURATION — passive check only (reflects a test Origin, reads
#  the response headers back; never attempts a cross-origin credentialed read)
# ════════════════════════════════════════════════════════════════════════════
: > "$WORK/cors_hits.tsv"
N_CORS=0
if (( CORS_ON )); then
    info "cors   probing up to ${DEEP_HOSTS_CAP} host(s) for reflected-origin misconfig…"
    TEST_ORIGIN="https://recon-cors-check.invalid"
    head -n "$DEEP_HOSTS_CAP" "$WORK/urls.txt" | while IFS= read -r u; do
        hdrs="$(curl -ks -m 6 -H "Origin: $TEST_ORIGIN" -D - -o /dev/null "$u" 2>/dev/null)"
        acao="$(printf '%s' "$hdrs" | grep -i '^access-control-allow-origin:' | tr -d '\r' | awk -F': ' '{print $2}')"
        acac="$(printf '%s' "$hdrs" | grep -i '^access-control-allow-credentials:' | tr -d '\r' | awk -F': ' '{print $2}')"
        if [[ $acao == "$TEST_ORIGIN" || $acao == "*" ]]; then
            note="reflects arbitrary Origin"
            [[ ${acac,,} == "true" && $acao == "$TEST_ORIGIN" ]] && note="reflects arbitrary Origin + allow-credentials:true (exploitable)"
            printf '%s\t%s\t%s\n' "$u" "$acao" "$note" >> "$WORK/cors_hits.tsv"
        fi
    done
    N_CORS=0; [[ -s $WORK/cors_hits.tsv ]] && N_CORS=$(wc -l < "$WORK/cors_hits.tsv" | tr -d ' ')
    if (( N_CORS > 0 )); then
        if grep -q 'exploitable' "$WORK/cors_hits.tsv"; then
            crit "critical" "cors" "cors-check" "$(grep -c 'exploitable' "$WORK/cors_hits.tsv") host(s) reflect arbitrary Origin WITH allow-credentials — cross-origin session theft possible"
        else
            crit "medium" "cors" "cors-check" "$N_CORS host(s) reflect arbitrary Origin in CORS headers"
        fi
    fi
fi

# ════════════════════════════════════════════════════════════════════════════
#  403 / WAF BYPASS — try other HTTP methods + common bypass headers
# ════════════════════════════════════════════════════════════════════════════
: > "$WORK/bypass_hits.tsv"
N_BYPASS_TARGETS=0; N_BYPASS_HITS=0
if (( BYPASS_ON )); then
    jqq '.[] | select(.status_code == 401 or .status_code == 403 or is_waf) | [.input, .url, (.status_code|s)] | @tsv' \
        | sort -u -t$'\t' -k1,1 | head -n "$BYPASS_MAX" > "$WORK/bypass_targets.tsv"
    N_BYPASS_TARGETS=$(wc -l < "$WORK/bypass_targets.tsv" | tr -d ' ')

    if (( N_BYPASS_TARGETS > 0 )); then
        cut -f2 "$WORK/bypass_targets.tsv" > "$WORK/bypass_urls.txt"
        # bash 3.2 (macOS default) has no associative arrays — look up original status via awk instead
        orig_status_for() {
            awk -F'\t' -v u="$1" '$2 == u { print $3; f = 1 } END { if (!f) print "?" }' "$WORK/bypass_targets.tsv"
        }

        info "bypass   trying alternate HTTP methods against ${N_BYPASS_TARGETS} blocked/WAF host(s)…"
        # NOTE: httpx's method flag is `-x` on recent releases (also accepts `-x all`);
        # if this errors on your version, check `httpx -h` for the current flag name.
        BYPASS_METHODS=(HEAD POST PUT PATCH DELETE OPTIONS TRACE)
        : > "$WORK/bypass_methods_raw.tsv"
        for m in "${BYPASS_METHODS[@]}"; do
            "$HTTPX" -l "$WORK/bypass_urls.txt" -x "$m" -silent -status-code -timeout 8 2>/dev/null \
                | awk -v m="$m" '{
                    url=$1; code="";
                    if (match($0, /\[[0-9]{3}\]/)) code = substr($0, RSTART+1, 3);
                    if (code != "") print url "\t" m "\t" code
                  }' >> "$WORK/bypass_methods_raw.tsv" 2>/dev/null
        done
        if [[ -s $WORK/bypass_methods_raw.tsv ]]; then
            while IFS=$'\t' read -r u m code; do
                if [[ $code =~ ^(2|3)[0-9]{2}$ ]]; then
                    printf '%s\t%s\t%s\t%s\n' "$u" "$m" "$(orig_status_for "$u")" "$code" >> "$WORK/bypass_hits.tsv"
                fi
            done < "$WORK/bypass_methods_raw.tsv"
        fi

        info "bypass   trying common WAF-bypass headers against up to 15 host(s)…"
        HEADER_TRICKS=(
            "X-Forwarded-For: 127.0.0.1" "X-Originating-IP: 127.0.0.1" "X-Remote-IP: 127.0.0.1"
            "X-Client-IP: 127.0.0.1" "X-Custom-IP-Authorization: 127.0.0.1"
            "X-Original-URL: /" "X-Rewrite-URL: /"
        )
        head -n 15 "$WORK/bypass_urls.txt" | while IFS= read -r u; do
            for hdr in "${HEADER_TRICKS[@]}"; do
                code="$(curl -ks -o /dev/null -w '%{http_code}' -m 6 -H "$hdr" "$u" 2>/dev/null)"
                if [[ $code =~ ^(2|3)[0-9]{2}$ ]]; then
                    printf '%s\t%s\t%s\t%s\n' "$u" "header: ${hdr%%:*}" "$(orig_status_for "$u")" "$code" >> "$WORK/bypass_hits.tsv"
                fi
            done
        done
    fi
    N_BYPASS_HITS=0; [[ -s $WORK/bypass_hits.tsv ]] && N_BYPASS_HITS=$(wc -l < "$WORK/bypass_hits.tsv" | tr -d ' ')
    (( N_BYPASS_HITS > 0 )) && crit "high" "waf-bypass" "bypass-probe" "$N_BYPASS_HITS method/header combination(s) bypassed a 401/403/WAF block"
fi

# ════════════════════════════════════════════════════════════════════════════
#  PUBLIC CLOUD-STORAGE BUCKET NAME-GUESSING (S3 / GCS / Azure Blob)
#  Only checks whether a bucket/container EXISTS and whether its listing is
#  public — never reads object contents.
# ════════════════════════════════════════════════════════════════════════════
: > "$WORK/buckets_found.tsv"
N_BUCKETS_TESTED=0; N_BUCKETS_FOUND=0
if (( BUCKETS_ON )); then
    base="${DOMAIN%%.*}"
    org="$(printf '%s' "$base" | tr -cd 'a-z0-9-')"
    SUFFIXES=("" -dev -staging -stage -prod -production -test -backup -backups -assets -static -media -uploads -files -data -logs -private -internal -public -www -cdn -images -db -config)
    : > "$WORK/bucket_names.txt"
    for s in "${SUFFIXES[@]}"; do printf '%s%s\n' "$org" "$s"; done | sort -u | head -n "$BUCKETS_MAX" > "$WORK/bucket_names.txt"
    N_BUCKETS_TESTED=$(wc -l < "$WORK/bucket_names.txt" | tr -d ' ')

    info "cloud buckets   testing ${N_BUCKETS_TESTED} S3/GCS/Azure name permutation(s) for ${org}*…"
    while IFS= read -r name; do
        [[ -z $name ]] && continue
        # S3 (virtual-hosted & path-style use same vhost endpoint for existence check)
        code="$(curl -ks -o /tmp/.bkt_s3_$$ -w '%{http_code}' -m 6 "https://${name}.s3.amazonaws.com/" 2>/dev/null)"
        if [[ $code == "200" ]]; then
            printf '%s\tS3\tpublic-listing\n' "$name" >> "$WORK/buckets_found.tsv"
        elif [[ $code == "403" ]]; then
            printf '%s\tS3\texists-private\n' "$name" >> "$WORK/buckets_found.tsv"
        fi
        rm -f /tmp/.bkt_s3_$$ 2>/dev/null
        # GCS
        code="$(curl -ks -o /tmp/.bkt_gcs_$$ -w '%{http_code}' -m 6 "https://storage.googleapis.com/${name}/" 2>/dev/null)"
        if [[ $code == "200" ]]; then
            printf '%s\tGCS\tpublic-listing\n' "$name" >> "$WORK/buckets_found.tsv"
        elif [[ $code == "403" ]]; then
            printf '%s\tGCS\texists-private\n' "$name" >> "$WORK/buckets_found.tsv"
        fi
        rm -f /tmp/.bkt_gcs_$$ 2>/dev/null
        # Azure Blob (storage account + default "data"/"files" container guesses — best-effort)
        acct="$(printf '%s' "$name" | tr -cd 'a-z0-9')"
        [[ -n $acct ]] && for container in data files public assets; do
            code="$(curl -ks -o /dev/null -w '%{http_code}' -m 5 "https://${acct}.blob.core.windows.net/${container}?restype=container&comp=list" 2>/dev/null)"
            [[ $code == "200" ]] && printf '%s/%s\tAzure\tpublic-listing\n' "$acct" "$container" >> "$WORK/buckets_found.tsv"
        done
    done < "$WORK/bucket_names.txt"

    sort -u -o "$WORK/buckets_found.tsv" "$WORK/buckets_found.tsv" 2>/dev/null || true
    N_BUCKETS_FOUND=0; [[ -s $WORK/buckets_found.tsv ]] && N_BUCKETS_FOUND=$(wc -l < "$WORK/buckets_found.tsv" | tr -d ' ')
    if grep -q 'public-listing' "$WORK/buckets_found.tsv" 2>/dev/null; then
        crit "critical" "cloud-bucket" "bucket-guess" "$(grep -c 'public-listing' "$WORK/buckets_found.tsv") publicly-listable storage bucket(s)/container(s) found"
    fi
fi

# ════════════════════════════════════════════════════════════════════════════
#  SHODAN InternetDB — ports, CVEs & tags for the IPs we think matter
# ════════════════════════════════════════════════════════════════════════════
: > "$WORK/idb_raw.txt"
N_IDB=0; N_IDB_VULN=0; N_IDB_TARGETS=0
if (( IDB_ON )) && have curl && have jq; then
    # "interesting" = direct origins, hot+live hosts, WAF-fronted hosts, and any
    # PTR neighbor that resolved to a different organization than the target.
    {
        jqq '[.[] | select(((.cdn // false) != true) or (hot and .status_code != null and .status_code < 400) or is_waf) | (.a // [])[]?] | .[]'
        [[ -s $WORK/ptr_classified.tsv ]] && awk -F'\t' '$3 ~ /other org/ { print $1 }' "$WORK/ptr_classified.tsv"
    } | sort -u | head -n "$IDB_MAX" > "$WORK/idb_ips.txt"
    N_IDB_TARGETS=$(wc -l < "$WORK/idb_ips.txt" | tr -d ' ')

    if (( N_IDB_TARGETS > 0 )); then
        info "shodan internetdb   querying ${N_IDB_TARGETS} interesting IP(s)…"
        while IFS= read -r ip; do
            resp="$(curl -s -m 8 "https://internetdb.shodan.io/${ip}" 2>/dev/null)"
            [[ -z $resp ]] && continue
            # a miss looks like {"detail":"No information available"} — skip those quietly
            if printf '%s' "$resp" | jq -e 'has("detail")' >/dev/null 2>&1; then continue; fi
            printf '%s\n' "$resp" | jq -c --arg ip "$ip" '. + {ip: $ip}' >> "$WORK/idb_raw.txt" 2>/dev/null
        done < "$WORK/idb_ips.txt"
        N_IDB=0; [[ -s $WORK/idb_raw.txt ]] && N_IDB=$(wc -l < "$WORK/idb_raw.txt" | tr -d ' ')
        N_IDB_VULN=0
        [[ -s $WORK/idb_raw.txt ]] && N_IDB_VULN=$(jq -s '[.[] | select((.vulns // []) | length > 0)] | length' "$WORK/idb_raw.txt" 2>/dev/null || echo 0)
        (( N_IDB_VULN > 0 )) && crit "high" "known-cve" "internetdb" "$N_IDB_VULN IP(s) with known CVEs registered against exposed services"
    fi
fi

# ── DASHBOARD ─────────────────────────────────────────────────────────────────
IFS=$'\t' read -r C_LIVE C_HOT C_HOTLIVE C_NOCDN C_AUTH C_WAF C_TK C_LEAK C_JWT < <(jqq '[
  length,
  ([.[]|select(hot)]|length),
  ([.[]|select(hot and .status_code != null and .status_code < 400)]|length),
  ([.[]|select((.cdn // false) != true)]|length),
  ([.[]|select(.status_code == 401 or .status_code == 403)]|length),
  ([.[]|select(is_waf)]|length),
  ([.[]|select(tkn)]|length),
  ([.[]|select([leak]|length > 0)]|length),
  ([.[]|select((.header // {}) | to_entries | any(.value|tostring|test("eyJ[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}\\.")))]|length)
] | @tsv')

JS_FOUND=0; JS_HITS=0; JS_SECRETTY=0; MAPS_FOUND=0
if (( JS_ON )); then
    JS_FOUND=$N_JS
    [[ -s $WORK/js_findings.tsv ]] && JS_HITS=$(cut -f1 "$WORK/js_findings.tsv" | sort -u | wc -l | tr -d ' ')
    [[ -s $WORK/js_findings.tsv ]] && JS_SECRETTY=$(grep -Eic 'critical|high' "$WORK/js_findings.tsv" || true)
    [[ -s $WORK/maps_live.txt  ]] && MAPS_FOUND=$(wc -l < "$WORK/maps_live.txt" | tr -d ' ')
fi

stat() { local c="$DIM"; (( $2 > 0 )) && c="$3"; printf '  %s%-30s%s %s%4s%s\n' "$DIM" "$1" "$RESET" "$c" "$2" "$RESET"; }

# ── CRITICAL FINDINGS — smart triage panel, highest severity first ───────────
N_CRIT=0; [[ -s $WORK/critical.tsv ]] && N_CRIT=$(wc -l < "$WORK/critical.tsv" | tr -d ' ')
if (( N_CRIT > 0 )); then
    rule "$RED" "CRITICAL FINDINGS — triaged, highest severity first" "$N_CRIT"
    awk -F'\t' -v OFS='\t' '{ r["critical"]=0; r["high"]=1; r["medium"]=2; r["low"]=3
                               print (r[$1]+0), $1, $2, $3, $4 }' "$WORK/critical.tsv" \
        | sort -t$'\t' -k1,1n | cut -f2- \
        | while IFS=$'\t' read -r sev cat src detail; do
            case "$sev" in
                critical) badge="${RED}${BOLD}[CRITICAL]${RESET}" ;;
                high)     badge="${RED}[HIGH]${RESET}" ;;
                medium)   badge="${YELLOW}[MEDIUM]${RESET}" ;;
                *)        badge="${DIM}[LOW]${RESET}" ;;
            esac
            printf '  %s %-16s %s\n' "$badge" "$cat" "$detail"
            printf '    %s└ source: %s%s\n' "$DIM" "$src" "$RESET"
        done
    printf '%s  note: this panel is a triage aid, not a verdict — confirm every item by hand before reporting it.%s\n' "$DIM" "$RESET"
else
    rule "$GREEN" "CRITICAL FINDINGS — triaged, highest severity first" "0"
    none_line
fi

rule "$CYAN" "SUMMARY  ·  $DOMAIN" ""
stat "live hosts"                       "$C_LIVE"     "$GREEN"
stat "hot subdomains"                   "$C_HOT"      "$RED"
stat "  └ live (status < 400)"          "$C_HOTLIVE"  "$RED"
stat "not behind a CDN"                 "$C_NOCDN"    "$YELLOW"
stat "401 / 403 gated"                  "$C_AUTH"     "$YELLOW"
stat "WAF signature detected"           "$C_WAF"      "$YELLOW"
if (( BYPASS_ON )); then
stat "blocked hosts tested for bypass"  "$N_BYPASS_TARGETS" "$CYAN"
stat "  └ possible bypasses found"      "$N_BYPASS_HITS"    "$RED"
fi
stat "takeover-prone CNAMEs"            "$C_TK"       "$MAGENTA"
stat "revealing headers"                "$C_LEAK"     "$YELLOW"
stat "JWT-like tokens in headers"       "$C_JWT"      "$RED"
if (( CORS_ON )); then
stat "CORS: reflected-origin hosts"     "$N_CORS"     "$RED"
fi
if (( API_ON )); then
stat "GraphQL introspection enabled"    "$N_GQL"      "$RED"
stat "Swagger/OpenAPI specs exposed"    "$N_OAPI"     "$YELLOW"
fi
if (( BUCKETS_ON )); then
stat "cloud bucket names tested"        "$N_BUCKETS_TESTED" "$VIOLET"
stat "  └ buckets found (any)"          "$N_BUCKETS_FOUND"  "$VIOLET"
fi
if (( PTR_ON )); then
stat "IPs reverse-resolved (PTR)"       "$PTR_RESOLVED" "$CYAN"
stat "  └ hidden hosts found via PTR"   "$PTR_NEW"    "$RED"
stat "  └ other-org neighbors on IP"    "$PTR_OTHER"  "$MAGENTA"
fi
if (( IDB_ON )); then
stat "IPs queried on Shodan InternetDB" "$N_IDB_TARGETS" "$VIOLET"
stat "  └ IPs with data returned"      "$N_IDB"      "$VIOLET"
stat "  └ IPs with known CVEs"         "$N_IDB_VULN" "$RED"
fi
if (( DEEP_ON )); then
stat "exposed files / backups"         "$N_DEEP"     "$BLUE"
stat "wayback: sensitive old URLs"     "${N_WBI:-0}" "$ORANGE"
stat "wayback: forgotten subdomains"   "${N_WBF:-0}" "$ORANGE"
stat "DNS TXT: notable records"        "${N_TXT:-0}" "$TEAL"
fi
if (( JS_ON )); then
stat "JS files discovered"              "$JS_FOUND"   "$CYAN"
stat "  └ JS files with sensitive hits" "$JS_HITS"    "$RED"
stat "  └ critical/high-sev secrets"    "$JS_SECRETTY" "$RED"
stat "exposed source maps (.js.map)"    "$MAPS_FOUND" "$RED"
fi

# ── PRIORITY + MASTER ─────────────────────────────────────────────────────────
table "PRIORITY TARGETS — hot & live" "HOST|STATUS|TITLE|TECH" '
  map(select(hot and .status_code != null and .status_code < 400)) | sort_by(.input) | .[]
  | [.input, (.status_code|s), (.title|s|trunc(40)), ((.tech//[])|j|trunc(40))] | @tsv' s

table "ALL LIVE HOSTS" "HOT|HOST|STATUS|TITLE|IP|CDN|TECH" '
  sort_by([(hot|not), .input]) | .[] | [
    (if hot then "▲" else "·" end), .input, (.status_code|s), (.title|s|trunc(34)),
    ((.a//[])|j|trunc(30)), (cdnname|s), ((.tech//[])|j|trunc(36))] | @tsv' hs

# ── PTR ───────────────────────────────────────────────────────────────────────
if (( PTR_ON )); then
    printf '\n%s%s%s\n' "$MAGENTA" "━━━━━━━━━━━━━━━━━━━━  REVERSE DNS (PTR)  ━━━━━━━━━━━━━━━━━━━━" "$RESET"
    if [[ -s $WORK/ptr_classified.tsv ]]; then
        rule "$YELLOW" "IP → hostname, classified" "$PTR_RESOLVED"
        {
            printf 'IP\tPTR HOSTNAME\tNOTE\n'
            sort -t$'\t' -k3,3 "$WORK/ptr_classified.tsv"
        } | tabulate | awk -v D="$DIM" -v R="$RED" -v M="$MAGENTA" -v Z="$RESET" '
            NR == 1 { print D $0 Z; next }
            /NEW via PTR/ { print R $0 Z; next }
            /other org/   { print M $0 Z; next }
            { print }' | sed 's/^/  /'
    else
        rule "$YELLOW" "IP → hostname, classified" "0"; none_line
    fi
    printf '%s  note: "other org" rows resolve to a different name than the target on a shared IP.%s\n' "$DIM" "$RESET"
    printf '%s        expected on CDNs/shared hosting, but worth a second look if unexpected.%s\n' "$DIM" "$RESET"
fi

# ── CLOUD BUCKETS ─────────────────────────────────────────────────────────────
if (( BUCKETS_ON )); then
    printf '\n%s%s%s\n' "$VIOLET" "━━━━━━━━━━━━━━━━━━  CLOUD STORAGE BUCKETS  ━━━━━━━━━━━━━━━━━━" "$RESET"
    rawtable "Bucket/container name permutations — existence & listing state" "NAME|PROVIDER|STATE" "$WORK/buckets_found.tsv"
    printf '%s  note: this only checks existence and whether LISTING is public — it never reads object\n' "$DIM"
    printf '        contents. "exists-private" just means the name is taken (common; not a finding by itself).%s\n' "$RESET"
fi

# ── API SURFACE ───────────────────────────────────────────────────────────────
if (( API_ON )); then
    printf '\n%s%s%s\n' "$RED" "━━━━━━━━━━━━━━━━━━━━━━  API SURFACE  ━━━━━━━━━━━━━━━━━━━━━━━━" "$RESET"
    rawtable "GraphQL endpoints with introspection enabled" "URL" "$WORK/graphql_open.txt"
    rawtable "Exposed Swagger / OpenAPI specs" "RESULT" "$WORK/openapi_found.txt"
fi

# ── CORS ──────────────────────────────────────────────────────────────────────
if (( CORS_ON )); then
    printf '\n%s%s%s\n' "$RED" "━━━━━━━━━━━━━━━━━━━━━━━━━  CORS  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━" "$RESET"
    rawtable "Reflected-origin CORS misconfiguration" "HOST|ACAO VALUE|NOTE" "$WORK/cors_hits.tsv"
fi

# ── SHODAN INTERNETDB ─────────────────────────────────────────────────────────
if (( IDB_ON )); then
    printf '\n%s%s%s\n' "$VIOLET" "━━━━━━━━━━━━━━━━━━  SHODAN INTERNETDB — INTERESTING IPs  ━━━━━━━━━━━━━━━━━━" "$RESET"
    rule "$VIOLET" "curl -s https://internetdb.shodan.io/<ip> | jq" "$N_IDB"
    if (( N_IDB == 0 )); then
        none_line
        printf '%s  note: InternetDB needs outbound internet to api.shodan.io — an empty result may just\n' "$DIM"
        printf '        mean no connectivity, not a clean IP.%s\n' "$RESET"
    else
        while IFS= read -r line; do
            ip="$(printf '%s' "$line" | jq -r '.ip')"
            nvulns="$(printf '%s' "$line" | jq '(.vulns // []) | length')"
            hcolor="$VIOLET"; (( nvulns > 0 )) && hcolor="$RED"
            printf '\n  %s● %s%s' "$hcolor" "$ip" "$RESET"
            (( nvulns > 0 )) && printf '  %s← %s known CVE(s)%s' "$RED" "$nvulns" "$RESET"
            printf '\n'
            printf '%s\n' "$line" | jq '.' | sed 's/^/      /'
        done < "$WORK/idb_raw.txt"
    fi
fi

# ── FINDINGS ──────────────────────────────────────────────────────────────────
printf '\n%s%s%s\n' "$MAGENTA" "━━━━━━━━━━━━━━━━━━━━━━━━  HTTP FINDINGS  ━━━━━━━━━━━━━━━━━━━━━━━━" "$RESET"

table "Direct origins — not behind a CDN" "HOST|STATUS|IP|ASN" '
  .[] | select((.cdn // false) != true)
  | [.input,(.status_code|s),((.a//[])|j|trunc(30)),(.asn.as_name|s|trunc(30))] | @tsv' s

table "AWS-hosted (CloudFront / S3 / ELB)" "HOST|STATUS|EVIDENCE" '
  .[] | ([cdnname,.asn.as_name,(.cname//[])[]]|map(select(.!=null)|tostring)|join(" ")) as $b
  | select($b|test("amazon|aws|cloudfront";"i")) | [.input,(.status_code|s),($b|trunc(60))] | @tsv' s

table "Auth-gated / WAF-blocked (401 · 403)" "HOST|STATUS|TITLE" '
  .[] | select(.status_code == 401 or .status_code == 403)
  | [.input,(.status_code|s),(.title|s|trunc(50))] | @tsv' s

if (( BYPASS_ON )); then
    rule "$RED" "403 / WAF bypass attempts — method & header switching" "$N_BYPASS_HITS"
    if (( N_BYPASS_HITS > 0 )); then
        { printf 'URL\tTRY\tORIGINAL\tNEW\n'; cat "$WORK/bypass_hits.tsv"; } | tabulate | style h | sed 's/^/  /'
        printf '%s  note: a 2xx/3xx on another method/header can be a real bypass, or just the normal\n' "$DIM"
        printf '        response for that verb — confirm by hand before reporting it.%s\n' "$RESET"
    elif (( N_BYPASS_TARGETS > 0 )); then
        printf '%s  tested %s blocked/WAF host(s) — no method or header bypass found%s\n' "$DIM" "$N_BYPASS_TARGETS" "$RESET"
    else
        none_line
    fi
fi

table "Third-party CNAMEs — takeover candidates" "HOST|CNAME" '
  .[] | .input as $h | (.cname//[])[] | select(test($tk;"i")) | [$h,.] | @tsv'

table "Interesting tech (CI · monitoring · repos)" "HOST|STATUS|TECH · TITLE" '
  .[] | select(((.tech//[])|join(" ")) + " " + (.title//"") | test($it;"i"))
  | [.input,(.status_code|s),((((.tech//[])|j)+" · "+(.title|s))|trunc(70))] | @tsv' s

table "Revealing response headers" "HOST|HEADER|VALUE" '
  .[] | .input as $h | leak | [$h,.key,(.value|tostring|trunc(70))] | @tsv'

table "JWT-like tokens in headers" "HOST|HEADER|VALUE" '
  .[] | .input as $h | (.header//{}) | to_entries[]
  | select(.value|tostring|test("eyJ[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}\\."))
  | [$h,.key,(.value|tostring|trunc(60))] | @tsv'

table "Tiny responses (<200 B) — stubs / redirects" "HOST|LEN|STATUS|TITLE" '
  .[] | select(.content_length != null and .content_length < 200)
  | [.input,(.content_length|s),(.status_code|s),(.title|s|trunc(40))] | @tsv' ""

table "Unusual JARM — differs from dominant edge" "HOST|JARM" '
  ([.[]|ja|select(. != null and . != "" and (test("^0+$")|not))]|group_by(.)|sort_by(-length)|(.[0][0]//"")) as $dom
  | .[] | select((ja) as $x | $x != null and $x != "" and ($x|test("^0+$")|not) and $x != $dom)
  | [.input, ja] | @tsv'

table "Shared favicons — sibling apps / admin panels" "FAVICON|HOSTS" '
  [.[]|select(.favicon != null and .favicon != "")] | group_by(.favicon)
  | map(select(length > 1)) | sort_by(-length) | .[]
  | [(.[0].favicon|s), (map(.input)|join(", ")|trunc(80))] | @tsv'

table "TLS certificates — soonest expiry first" "HOST|ISSUER|CN|EXPIRES" '
  map(select(.tls != null)) | sort_by(.tls.not_after // "") | .[0:15] | .[]
  | [.input,((.tls.issuer_org//[])|j|trunc(24)),(.tls.subject_cn|s|trunc(34)),(.tls.not_after|s)] | @tsv'

# ── JS FINDINGS ───────────────────────────────────────────────────────────────
if (( JS_ON )); then
    printf '\n%s%s%s\n' "$MAGENTA" "━━━━━━━━━━━━━━━  JS FILES — SENSITIVE CONTENT  ━━━━━━━━━━━━━━━" "$RESET"
    rawtable "Secrets & sensitive references found in JS (severity-sorted)" "JS FILE|TYPE|MATCH" "$WORK/js_findings.tsv"
    rule "$YELLOW" "Exposed source maps (.js.map)" "$MAPS_FOUND"
    if (( MAPS_FOUND > 0 )); then sed 's/^/  /' "$WORK/maps_live.txt"; else none_line; fi
    if (( ENTROPY_ON )); then
        rawtable "High-entropy unlabeled strings (heuristic, verify by hand)" "JS FILE|TOKEN (truncated)|ENTROPY" "$WORK/js_entropy.tsv"
    fi
    if (( ENDPOINTS_ON )); then
        rawtable "API endpoints referenced only in JS" "ENDPOINT" "$WORK/js_endpoints.txt"
    fi
    printf '%s  note: these are heuristic regex/entropy matches — verify every hit by hand before reporting it.%s\n' "$DIM" "$RESET"
fi

# ── Optional active scanners ──────────────────────────────────────────────────
if have subzy || have nuclei; then
    printf '\n%s%s%s\n' "$MAGENTA" "━━━━━━━━━━━━━━━━━━━━  TAKEOVER SCANNERS  ━━━━━━━━━━━━━━━━━━━━" "$RESET"
    if have subzy; then
        info "subzy…"
        out="$(subzy run --targets "$WORK/hosts.txt" --hide_fails 2>/dev/null)"
        rule "$YELLOW" "subzy" ""; if [[ -n $out ]]; then printf '%s\n' "$out" | sed 's/^/  /'; else none_line; fi
    fi
    if have nuclei; then
        info "nuclei takeover templates…"
        out="$(nuclei -l "$WORK/urls.txt" -t http/takeovers/ -silent 2>/dev/null | head -n 20)"
        rule "$YELLOW" "nuclei · takeovers" ""; if [[ -n $out ]]; then printf '%s\n' "$out" | sed 's/^/  /'; else none_line; fi
    fi
fi

# ── Tech distribution ─────────────────────────────────────────────────────────
rule "$CYAN" "TECHNOLOGY DISTRIBUTION" "top 12"
jq -r '.[].tech[]?' "$JSON" | sort | uniq -c | sort -rn | head -n 12 | awk -v C="$CYAN" -v D="$DIM" -v Z="$RESET" '
    { n[NR] = $1; $1 = ""; sub(/^ /, ""); t[NR] = $0; if ($0 != "" && n[NR] > m) m = n[NR] }
    END { for (i = 1; i <= NR; i++) {
            w = int(n[i] * 30 / (m ? m : 1)); if (w < 1) w = 1; b = ""
            for (k = 0; k < w; k++) b = b "█"
            printf "  %-22s %s%s%s %s%d%s\n", substr(t[i], 1, 22), C, b, Z, D, n[i], Z } }'

echo
printf '%s╰─ done in %ss · nothing written to disk ─╯%s\n' "$DIM" "$SECONDS" "$RESET"
