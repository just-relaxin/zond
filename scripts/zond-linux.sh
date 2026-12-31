#!/usr/bin/env bash
# zond v1.3 — Linux
# Диагностика зомби-подключений и сети прямо в терминале, снимок, проверка папок и откат.
# Отчёт сохраняется в ~/Downloads/zond/zond-report.json (+ zond-deep-report.json, zond-kernel-report.json, zond-summary.md).
# Флаги: --probe | --full | --save-baseline | --scan <путь> | --rollback | --deep | --kernel | --offline-scan [путь] | --long-stream [сек] | --fix (без флагов — меню)

set -u
BACKUP_DIR="${HOME}/.zond/backup"

zond_out_dir() {
  local dl=""
  if command -v xdg-user-dir >/dev/null 2>&1; then
    dl="$(xdg-user-dir DOWNLOAD 2>/dev/null || true)"
  fi
  if [ -z "${dl}" ] || [ "${dl}" = "${HOME}" ]; then
    dl="${HOME}/Downloads"
  fi
  local out_dir="${dl}/zond"
  mkdir -p "${out_dir}"
  printf '%s' "${out_dir}"
}

ZOND_BAD_HOSTS_RE='(sberbank|tbank|tinkoff|gosuslugi|vtb|alfabank|kaspersky|drweb|eset|virustotal|github\.com)'

zond_json_esc() {
  local s="${1:-}"
  if command -v python3 >/dev/null 2>&1; then
    python3 -c 'import json,sys; print(json.dumps(sys.argv[1], ensure_ascii=False)[1:-1])' "${s}" 2>/dev/null && return 0
  fi
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  s="${s//$'\n'/\\n}"
  s="${s//$'\r'/}"
  s="${s//$'\t'/\\t}"
  printf '%s' "${s}"
}

zond_collect_state() {
  HOSTS_HASH="missing"
  HOSTS_LINES=0
  HOSTS_HIJACK=0
  if [ -f /etc/hosts ]; then
    HOSTS_HASH="$(sha256sum /etc/hosts | awk '{print substr($1,1,12)}')"
    HOSTS_LINES="$(grep -cve '^[[:space:]]*$' -e '^[[:space:]]*#' /etc/hosts 2>/dev/null || true)"
    HOSTS_HIJACK="$(grep -Eci "^[[:space:]]*[^#].*\\b${ZOND_BAD_HOSTS_RE}\\b" /etc/hosts 2>/dev/null || true)"
    HOSTS_LINES="${HOSTS_LINES:-0}"
    HOSTS_HIJACK="${HOSTS_HIJACK:-0}"
  fi

  PROXY_MODE="none"
  if command -v gsettings >/dev/null 2>&1; then
    PROXY_MODE="$(gsettings get org.gnome.system.proxy mode 2>/dev/null | tr -d "'" || echo none)"
  fi

  ENV_PROXY=""
  for v in HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy; do
    val="${!v:-}"
    [ -n "${val}" ] && ENV_PROXY="${ENV_PROXY}${ENV_PROXY:+; }${v}=${val}"
  done
  [ -z "${ENV_PROXY}" ] && ENV_PROXY="none"

  DNS_LIST="$(grep '^nameserver' /etc/resolv.conf 2>/dev/null | awk '{print $2}' | paste -sd ', ' -)"
  if command -v resolvectl >/dev/null 2>&1 && ([ -z "${DNS_LIST}" ] || [ "${DNS_LIST}" = "127.0.0.53" ]); then
    local rs_dns
    rs_dns="$(resolvectl dns 2>/dev/null | sed 's/^[^:]*:[[:space:]]*//' | tr ' ' '\n' | grep -E '^[0-9a-fA-F.:]+$' | sort -u | paste -sd ', ' - || true)"
    [ -n "${rs_dns}" ] && DNS_LIST="${rs_dns} (через 127.0.0.53)"
  fi
  [ -z "${DNS_LIST}" ] && DNS_LIST="auto"

  NFT_STATUS="none"
  if command -v nft >/dev/null 2>&1; then
    if nft list ruleset 2>/dev/null | grep -qiE 'zapret|queue|tproxy|mark'; then
      NFT_STATUS="active (zapret/queue/tproxy)"
    fi
  fi

  IPT_STATUS="none"
  if command -v iptables >/dev/null 2>&1; then
    if iptables -t mangle -S 2>/dev/null | grep -qiE 'NFQUEUE|MARK|TPROXY'; then
      IPT_STATUS="mangle-active"
    fi
  fi

  TUN_IFACES="none"
  if command -v ip >/dev/null 2>&1; then
    local raw_if
    raw_if="$(ip -o link show 2>/dev/null | awk -F': ' '{print $2}' | grep -E '^(tun|tap|wg|amnezia|mihomo|sing|Meta|tailscale|zt)' | paste -sd ', ' - || true)"
    [ -n "${raw_if}" ] && TUN_IFACES="${raw_if}"
  fi

  ROUTE_INFO="ok"
  if command -v ip >/dev/null 2>&1; then
    local split_cnt def_cnt
    split_cnt="$(ip route show 2>/dev/null | grep -cE '^(0\.0\.0\.0/1|128\.0\.0\.0/1)\b' || true)"
    def_cnt="$(ip route show default 2>/dev/null | wc -l | tr -d ' ')"
    if [ "${split_cnt:-0}" -gt 0 ]; then
      ROUTE_INFO="split-маршруты (${split_cnt}), default: ${def_cnt}"
    elif [ "${def_cnt:-0}" -gt 1 ]; then
      ROUTE_INFO="несколько default-шлюзов (${def_cnt})"
    fi
  fi

  IP_RULES="none"
  if command -v ip >/dev/null 2>&1; then
    local rule_cnt
    rule_cnt="$(ip rule show 2>/dev/null | grep -cvE '^(0|32766|32767):' || true)"
    [ "${rule_cnt:-0}" -gt 0 ] && IP_RULES="кастомных правил: ${rule_cnt}"
  fi

  CUSTOM_CA="clean"
  if [ -d /usr/local/share/ca-certificates ]; then
    local ca_files ca_mincifry=0
    ca_files="$(find /usr/local/share/ca-certificates -type f 2>/dev/null | wc -l | tr -d ' ')"
    if [ "${ca_files:-0}" -gt 0 ]; then
      if find /usr/local/share/ca-certificates -type f 2>/dev/null | grep -qiE 'russian.*trusted|mincifry|mincomsvyaz|gosuslugi'; then
        ca_mincifry=1
      elif command -v openssl >/dev/null 2>&1; then
        while IFS= read -r cf; do
          openssl x509 -in "${cf}" -noout -subject 2>/dev/null | grep -qiE 'russian trusted|mincifry|mincomsvyaz|минкомсвязь|минцифр|нуц|roskazna' && ca_mincifry=1
        done < <(find /usr/local/share/ca-certificates -type f 2>/dev/null)
      fi
      if [ "${ca_mincifry}" -eq 1 ]; then
        CUSTOM_CA="нежелательный Root CA Минцифры/НУЦ (файлов: ${ca_files})"
      else
        CUSTOM_CA="файлов в ca-certificates: ${ca_files}"
      fi
    fi
  fi

  VPN_PROCS="none"
  local raw_p
  raw_p="$(ps -eo comm= 2>/dev/null | grep -Ei '^(nfqws|tpws|ciadpi|xray|v2ray|sing-box|hiddify|mihomo|clash|amnezia|wireguard|tor|openvpn|ss-local|shadowsocks)$' | sort -u | paste -sd ', ' - || true)"
  [ -n "${raw_p}" ] && VPN_PROCS="${raw_p}"

  ZAPRET_ON=0
  if ps -eo comm= 2>/dev/null | grep -qEi '^(nfqws|tpws)$'; then
    ZAPRET_ON=1
  elif [ "${NFT_STATUS}" != "none" ] || [ "${IPT_STATUS}" != "none" ]; then
    ZAPRET_ON=1
  fi
  BYEDPI_ON=0
  ps -eo comm= 2>/dev/null | grep -qEi '^ciadpi$' && BYEDPI_ON=1
}

zond_baseline() {
  mkdir -p "${BACKUP_DIR}"
  zond_collect_state
  cp /etc/hosts "${BACKUP_DIR}/hosts" 2>/dev/null || true
  if command -v python3 >/dev/null 2>&1; then
    Z_TS="$(date -Iseconds)" Z_HH="${HOSTS_HASH}" Z_HL="${HOSTS_LINES}" Z_PM="${PROXY_MODE}" \
    Z_EP="${ENV_PROXY}" Z_DNS="${DNS_LIST}" Z_NFT="${NFT_STATUS}" Z_IPT="${IPT_STATUS}" \
    Z_TUN="${TUN_IFACES}" Z_RT="${ROUTE_INFO}" Z_IR="${IP_RULES}" Z_CA="${CUSTOM_CA}" \
    Z_VP="${VPN_PROCS}" python3 - <<'PYEOF' > "${BACKUP_DIR}/baseline.json"
import json, os
print(json.dumps({
    "savedAt": os.environ.get("Z_TS", ""),
    "hostsHash": os.environ.get("Z_HH", ""),
    "hostsLines": int(os.environ.get("Z_HL", "0") or 0),
    "proxyMode": os.environ.get("Z_PM", "none"),
    "envProxy": os.environ.get("Z_EP", "none"),
    "dns": os.environ.get("Z_DNS", ""),
    "nft": os.environ.get("Z_NFT", "none"),
    "iptables": os.environ.get("Z_IPT", "none"),
    "tunIfaces": os.environ.get("Z_TUN", "none"),
    "routeInfo": os.environ.get("Z_RT", "ok"),
    "ipRules": os.environ.get("Z_IR", "none"),
    "customCa": os.environ.get("Z_CA", "clean"),
    "vpnProcs": os.environ.get("Z_VP", "none"),
}, ensure_ascii=False))
PYEOF
  else
    printf '{"savedAt":"%s","hostsHash":"%s","hostsLines":%s,"proxyMode":"%s","dns":"%s","nft":"%s"}\n' \
      "$(date -Iseconds)" "${HOSTS_HASH}" "${HOSTS_LINES}" "${PROXY_MODE}" "${DNS_LIST}" "${NFT_STATUS}" > "${BACKUP_DIR}/baseline.json"
  fi
  echo ""
  echo "[zond] Снимок сети сохранён: ${BACKUP_DIR}"
}

zond_probe() {
  if [ ! -f "${BACKUP_DIR}/baseline.json" ]; then
    echo "[zond] Снимок сети ещё не создан — сохраняю автоматически..."
    zond_baseline
  fi
  echo ""
  echo "[zond] Проверка сети и зомби-хвостов..."
  mkdir -p "${BACKUP_DIR}"
  zond_collect_state

  PORTS_JSON="[]"
  PORTS_TEXT=""
  LAN_EXPOSED=0
  VPN_DETECTED=0
  if echo "${DNS_LIST}" | grep -qE '(^|[ ,])(172\.19\.0\.|198\.18\.|10\.254\.|100\.64\.)'; then
    VPN_DETECTED=1
  fi
  [ "${TUN_IFACES}" != "none" ] && VPN_DETECTED=1
  [ "${VPN_PROCS}" != "none" ] && VPN_DETECTED=1

  if command -v ss >/dev/null 2>&1; then
    local raw_ports
    raw_ports="$(ss -tlnp 2>/dev/null | awk '
      NR>1 {
        addr=$4; proc=$6
        split(addr, parts, ":"); port=parts[length(parts)]
        if (port ~ /^(1080|1081|1082|10800|10808|10809|10810|2080|2081|3128|7890|7891|7897|8080|8118|8888|9050|9051|12334|20808)$/) {
          sub(/:[^:]+$/, "", addr)
          gsub(/"/, "", proc)
          if (addr == "*") addr = "0.0.0.0"
          printf "%s|%s|%s\n", addr, port, proc
        }
      }
    ')"
    if [ -n "${raw_ports}" ]; then
      PORTS_JSON=""
      while IFS='|' read -r p_addr p_port p_proc; do
        [ -z "${p_port}" ] && continue
        [ -n "${PORTS_JSON}" ] && PORTS_JSON="${PORTS_JSON},"
        PORTS_JSON="${PORTS_JSON}{\"port\":${p_port},\"bindAddress\":\"$(zond_json_esc "${p_addr}")\",\"processName\":\"$(zond_json_esc "${p_proc}")\",\"authRequired\":false}"
        if [ "${p_addr}" = "127.0.0.1" ] || [ "${p_addr}" = "[::1]" ] || [ "${p_addr}" = "::1" ]; then
          PORTS_TEXT="${PORTS_TEXT}  [ok] ${p_addr}:${p_port} (${p_proc}) — только localhost\n"
        else
          LAN_EXPOSED=1
          PORTS_TEXT="${PORTS_TEXT}  [!]  ${p_addr}:${p_port} (${p_proc}) — ОТКРЫТ В СЕТЬ без авторизации\n"
        fi
      done <<< "${raw_ports}"
      PORTS_JSON="[${PORTS_JSON}]"
    fi
  fi

  # Аудит активных VPN/обходчиков (путь, SHA-256, удалённые серверы TCP) и локальных признаков стиллера
  VPN_AUDIT_TEXT=""
  STEALER_FLAGS=""
  HAS_STEALER_FLAG=0
  local vpn_pid_lines
  vpn_pid_lines="$(ps -eo pid=,comm= 2>/dev/null | grep -Ei '[[:space:]](nfqws|tpws|ciadpi|xray|v2ray|sing-box|hiddify|mihomo|clash|amnezia|wireguard|tor|openvpn|ss-local|shadowsocks)$' || true)"
  if [ -n "${vpn_pid_lines}" ]; then
    local seen_vpn=""
    while read -r vp_pid vp_comm; do
      [ -z "${vp_pid}" ] && continue
      local vp_exe vp_sha="-" vp_eps="" vp_key=""
      vp_exe="$(readlink -f "/proc/${vp_pid}/exe" 2>/dev/null || echo 'нет доступа')"
      if [ -r "${vp_exe}" ]; then
        vp_sha="$(sha256sum "${vp_exe}" 2>/dev/null | awk '{print substr($1,1,16)}')"
      fi
      vp_key="${vp_comm}|${vp_exe}|${vp_sha}"
      case "|${seen_vpn}|" in *"|${vp_key}|"*) continue ;; esac
      seen_vpn="${seen_vpn}|${vp_key}"
      local is_susp=0
      if echo "${vp_exe}" | grep -qE '^(/tmp/|/dev/shm/|/var/tmp/)'; then
        HAS_STEALER_FLAG=1
        is_susp=1
        STEALER_FLAGS="${STEALER_FLAGS}  [!] Процесс ${vp_comm} запущен из временного каталога (${vp_exe})\n"
      fi
      if command -v ss >/dev/null 2>&1; then
        vp_eps="$(ss -tnp state established 2>/dev/null | grep "pid=${vp_pid}," | awk '{print $4}' | grep -vE '^(127\.|\[::1\]|::1:)' | sort -u | head -n 6 | paste -sd ', ' - || true)"
      fi
      if [ -n "${vp_eps}" ]; then
        VPN_AUDIT_TEXT="${VPN_AUDIT_TEXT}  * ${vp_comm}  SHA256:${vp_sha}  -> ${vp_eps}\n    ${vp_exe}\n"
      elif [ "${is_susp}" -eq 1 ]; then
        VPN_AUDIT_TEXT="${VPN_AUDIT_TEXT}  * ${vp_comm}  SHA256:${vp_sha}\n    ${vp_exe}\n"
      else
        VPN_AUDIT_TEXT="${VPN_AUDIT_TEXT}  * ${vp_comm}  SHA256:${vp_sha}\n"
      fi
    done <<< "${vpn_pid_lines}"
  fi

  if [ "${ENV_PROXY}" != "none" ]; then
    if echo "${ENV_PROXY}" | grep -vqE '(127\.0\.0\.1|localhost|\[::1\])'; then
      HAS_STEALER_FLAG=1
      STEALER_FLAGS="${STEALER_FLAGS}  [!] Env-прокси указывает на внешний адрес: ${ENV_PROXY}\n"
    fi
  fi
  if [ "${CUSTOM_CA}" != "clean" ]; then
    HAS_STEALER_FLAG=1
    STEALER_FLAGS="${STEALER_FLAGS}  [!] В /usr/local/share/ca-certificates найдены сторонние сертификаты (${CUSTOM_CA})\n"
  fi
  if command -v crontab >/dev/null 2>&1; then
    if crontab -l 2>/dev/null | grep -qiE '(curl.*\|.*sh|wget.*\|.*sh|catbox\.moe|pastebin\.com/raw|base64[[:space:]]+-d|/tmp/.*chmod|chmod[[:space:]]+\+x[[:space:]]+/tmp/)'; then
      HAS_STEALER_FLAG=1
      STEALER_FLAGS="${STEALER_FLAGS}  [!] Подозрительная строка в crontab пользователя\n"
    fi
  fi

  _SPIN_PID=""
  start_dots() {
    local lbl="$1"
    if [ -t 1 ]; then
      printf '  %s   ' "${lbl}"
      (
        local i=0
        while true; do
          case $((i % 6)) in
            0) f='.  ' ;; 1) f='.. ' ;; 2) f='...' ;;
            3) f=' ..' ;; 4) f='  .' ;; 5) f='   ' ;;
          esac
          printf '\r  %s%s' "${lbl}" "${f}"
          i=$((i + 1))
          sleep 0.18
        done
      ) &
      _SPIN_PID=$!
    fi
  }
  stop_dots() {
    local lbl="$1" ok="$2" note="${3:-}"
    if [ -n "${_SPIN_PID}" ]; then
      kill "${_SPIN_PID}" 2>/dev/null || true
      wait "${_SPIN_PID}" 2>/dev/null || true
      _SPIN_PID=""
    fi
    local mark="✓" col="\033[32m"
    if [ "${ok}" != "1" ]; then
      mark="!"
      col="\033[33m"
    fi
    local suffix=""
    [ -n "${note}" ] && suffix=" (${note})"
    if [ -t 1 ]; then
      printf '\r%b  %s %s%s\033[0m                    \n' "${col}" "${lbl}" "${mark}" "${suffix}"
    else
      printf '  %s %s%s\n' "${lbl}" "${mark}" "${suffix}"
    fi
  }

  STAGE_JSON='[{"stage":"0_tcp","label":"TCP + TLS","bytesTarget":1,"bytesReceived":0,"latencyMs":null,"status":"timeout","note":"curl не найден"}]'
  STREAM_TEXT="  curl не найден — тест потока пропущен"
  STREAM_BROKEN=0
  if command -v curl >/dev/null 2>&1; then
    start_dots "[1/2] Поток 2 МБ (Cloudflare, лимит 8 сек)"
    BYTES="$(curl -sS -o /dev/null --connect-timeout 3 --max-time 8 -w '%{size_download}|%{time_total}' 'https://speed.cloudflare.com/__down?bytes=2097152' 2>/dev/null || echo '0|0')"
    DL="${BYTES%%|*}"
    TT="${BYTES##*|}"
    MS="$(awk -v t="${TT:-0}" 'BEGIN { printf "%d", t*1000 }')"
    ST16="stall"; [ "${DL:-0}" -ge 16384 ] && ST16="ok"
    ST64="stall"; [ "${DL:-0}" -ge 65536 ] && ST64="ok"
    ST2M="stall"; [ "${DL:-0}" -ge 2097152 ] && ST2M="ok"
    if [ "${ST16}" != "ok" ] || [ "${ST64}" != "ok" ] || [ "${ST2M}" != "ok" ]; then
      STREAM_BROKEN=1
      stop_dots "[1/2] Поток 2 МБ (Cloudflare, лимит 8 сек)" 0 "обрыв или таймаут"
    else
      stop_dots "[1/2] Поток 2 МБ (Cloudflare, лимит 8 сек)" 1
    fi
    ST0="timeout"; B0=0
    if [ "${DL:-0}" -gt 0 ]; then ST0="ok"; B0=1; fi
    STAGE_JSON="$(printf '[{"stage":"0_tcp","label":"TCP + TLS","bytesTarget":1,"bytesReceived":%s,"latencyMs":%s,"status":"%s","note":"Рукопожатие"},{"stage":"16kb","label":"16 КБ","bytesTarget":16384,"bytesReceived":%s,"latencyMs":%s,"status":"%s","note":"Порог заморозки ТСПУ"},{"stage":"64kb","label":"64 КБ","bytesTarget":65536,"bytesReceived":%s,"latencyMs":%s,"status":"%s","note":"Устойчивость потока"},{"stage":"2mb","label":"2 МБ","bytesTarget":2097152,"bytesReceived":%s,"latencyMs":%s,"status":"%s","note":"Полный отрезок"}]' \
      "${B0}" "${MS}" "${ST0}" "${DL:-0}" "${MS}" "${ST16}" "${DL:-0}" "${MS}" "${ST64}" "${DL:-0}" "${MS}" "${ST2M}")"
    STREAM_TEXT="$(printf '  16 КБ: %s | 64 КБ: %s | 2 МБ: %s (%s байт, %s ms)' "${ST16}" "${ST64}" "${ST2M}" "${DL:-0}" "${MS}")"
  fi

  # Дополнительные проверки через python3: Yandex/Cloudflare STUN, утечка UDP/WebRTC, Discord RTC, DNS и сервисы
  UDP_STUN_OK="null"
  DISCORD_RTC_OK="null"
  QUIC_OK="null"
  DOH_REACH_OK="null"
  IPV6_LEAK="false"
  DNS_LEAK="false"
  UDP_NOTE="python3 не найден — STUN и Discord RTC не измерялись."
  STUN_LINE="  UDP STUN:     не проверялось (нужен python3)"
  WEBRTC_LINE="  WebRTC/UDP:   не проверялось"
  RTC_LINE="  Discord RTC:  не проверялось"
  QUIC_LINE="  QUIC UDP 443: не проверялось"
  DOH_LINE="  DoH (HTTPS):  не проверялось"
  DNS_CHECK_TEXT=""
  DNS_RESOLVER_JSON="{}"
  BASE_SAVED_AT=""
  BASE_DIFF_JSON="[]"
  BASE_DIFF_TEXT=""
  COLLATERAL_TEXT=""
  COLLATERAL_JSON="[]"
  HAS_LEAK_FAIL=0

  if command -v ip >/dev/null 2>&1; then
    if [ "${VPN_DETECTED}" -eq 1 ] && ip -6 route show default 2>/dev/null | grep -E '^default\b' | grep -vqE 'dev (tun|tap|wg|amnezia|mihomo|sing|Meta|tailscale|zt|utun)'; then
      IPV6_LEAK="true"
    fi
  fi

  if command -v python3 >/dev/null 2>&1; then
    start_dots "[2/2] DNS, сервисы, UDP STUN и Discord RTC"
    local py_out
    py_out="$(Z_VPN_ON="${VPN_DETECTED}" Z_BASE="${BACKUP_DIR}/baseline.json" \
      Z_HH="${HOSTS_HASH}" Z_PM="${PROXY_MODE}" Z_EP="${ENV_PROXY}" \
      Z_DNS="${DNS_LIST}" Z_TUN="${TUN_IFACES}" Z_RT="${ROUTE_INFO}" \
      Z_IR="${IP_RULES}" Z_NFT="${NFT_STATUS}" Z_IPT="${IPT_STATUS}" \
      Z_CA="${CUSTOM_CA}" Z_VP="${VPN_PROCS}" \
      python3 - <<'PYEOF'
import json, os, re, socket, ssl, struct, time, urllib.error, urllib.request

def stun_probe(host, port):
    s = None
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(2.5)
        req = struct.pack("!HHI", 0x0001, 0, 0x2112A442) + os.urandom(12)
        t0 = time.monotonic()
        s.sendto(req, (host, port))
        data, _ = s.recvfrom(2048)
        ms = int((time.monotonic() - t0) * 1000)
        if len(data) >= 20 and data[0:2] == b"\x01\x01":
            mapped = None
            idx = 20
            while idx + 4 <= len(data):
                atype, alen = struct.unpack("!HH", data[idx:idx+4])
                aval = data[idx+4:idx+4+alen]
                if atype == 0x0020 and alen >= 8 and aval[1] == 0x01:
                    raw = bytes(b ^ m for b, m in zip(aval[4:8], b"\x21\x12\xA4\x42"))
                    mapped = socket.inet_ntop(socket.AF_INET, raw)
                    break
                elif atype == 0x0001 and alen >= 8 and aval[1] == 0x01 and not mapped:
                    mapped = socket.inet_ntop(socket.AF_INET, aval[4:8])
                idx += 4 + ((alen + 3) & ~3)
            return True, f"{host}:{port}", ms, mapped
    except Exception:
        pass
    finally:
        if s:
            try: s.close()
            except Exception: pass
    return False, f"{host}:{port}", None, None

def http_ok(url):
    try:
        t0 = time.monotonic()
        req = urllib.request.Request(url, headers={"User-Agent": "zond/1.3"}, method="HEAD")
        with urllib.request.urlopen(req, timeout=4) as r:
            return r.status < 500, int((time.monotonic() - t0) * 1000)
    except urllib.error.HTTPError as e:
        return e.code < 500, None
    except Exception:
        return False, None

def tls_ok(host, port=443):
    try:
        t0 = time.monotonic()
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=3.5) as sock:
            with ctx.wrap_socket(sock, server_hostname=host):
                return True, int((time.monotonic() - t0) * 1000)
    except Exception:
        return False, None

ok_s, src, sms, mapped = stun_probe("stun.rtc.yandex.net", 3478)
ok_cf, src_cf, sms_cf, mapped_cf = stun_probe("stun.cloudflare.com", 3478)
if not ok_s and ok_cf:
    ok_s, src, sms, mapped = True, f"{src_cf} (резерв; Яндекс не ответил)", sms_cf, mapped_cf

https_ip = None
try:
    with urllib.request.urlopen("https://api.ipify.org", timeout=3) as r:
        txt = r.read().decode("utf-8", "ignore").strip()
        if txt.count(".") == 3:
            https_ip = txt
except Exception:
    pass

udp_leak = False
if https_ip and ok_cf and mapped_cf:
    if https_ip != mapped_cf:
        udp_leak = True
        leak_note = f"УТЕЧКА UDP/WebRTC! HTTPS ({https_ip}) и Cloudflare STUN ({mapped_cf}) видят разные IP."
    elif mapped and mapped != https_ip:
        leak_note = f"OK (Cloudflare STUN и HTTPS через VPN: {https_ip}; yandex.net идёт напрямую - split-route)"
    else:
        leak_note = "OK (HTTPS и UDP STUN выходят с одного IP)"
elif https_ip and mapped:
    if https_ip == mapped:
        leak_note = "OK (HTTPS и UDP STUN выходят с одного IP)"
    else:
        leak_note = "split-route: yandex.net идёт напрямую (Cloudflare STUN не ответил для сверки)"
else:
    leak_note = "не удалось сравнить (нет HTTPS IP или STUN)"

def resolve_doh_ipv4(domain):
    for prov, url in (
        ("cloudflare", f"https://cloudflare-dns.com/dns-query?name={domain}&type=A"),
        ("google", f"https://dns.google/resolve?name={domain}&type=A"),
    ):
        try:
            req = urllib.request.Request(url, headers={"Accept": "application/dns-json", "User-Agent": "zond/1.3"})
            with urllib.request.urlopen(req, timeout=2.5) as r:
                if r.status == 200:
                    data = json.loads(r.read().decode("utf-8", errors="ignore"))
                    ips = []
                    for an in (data.get("Answer") or []):
                        if an.get("type") == 1 and re.match(r"^\d{1,3}(\.\d{1,3}){3}$", str(an.get("data", ""))):
                            ip = str(an["data"])
                            if ip not in ips:
                                ips.append(ip)
                    if ips:
                        return True, prov, ips
        except Exception:
            pass
    return False, "", []

dns_lines = []
dns_vs_doh = []
dns_sinkhole = False
dns_spoof_warn = False
for dom in ("ya.ru", "discord.com", "github.com", "youtube.com"):
    doh_ok, doh_src, doh_ips = resolve_doh_ipv4(dom)
    try:
        ips = sorted(set(x[4][0] for x in socket.getaddrinfo(dom, None, socket.AF_INET)))[:4]
        ip_show = ", ".join(ips[:2])
        tag = "ok"
        cmp_status = "ok"
        if any(i in ("127.0.0.1", "0.0.0.0") for i in ips):
            tag = "[!] ПОДМЕНА DNS (sinkhole)"
            cmp_status = "sinkhole"
            dns_sinkhole = True
        elif any(i.startswith(("198.18.", "172.19.0.")) for i in ips):
            tag = "Fake-IP (VPN/TUN)"
            cmp_status = "fake_ip"
        elif doh_ok:
            exact = any(si == di for si in ips for di in doh_ips)
            subnet = any(".".join(si.split(".")[:2]) == ".".join(di.split(".")[:2]) for si in ips for di in doh_ips)
            if exact:
                tag = "OK (совпадает с DoH)"
                cmp_status = "match"
            elif subnet:
                tag = f"OK (та же подсеть /16, DoH: {doh_src})"
                cmp_status = "match_subnet"
            else:
                doh_show = ", ".join(doh_ips[:2])
                tag = f"[~] РАСХОЖДЕНИЕ с DoH (система: {ip_show} | DoH {doh_src}: {doh_show})"
                cmp_status = "mismatch"
                dns_spoof_warn = True
        else:
            tag = "ok (DoH недоступен для сверки)"
            cmp_status = "doh_unavailable"
        dns_lines.append(f"  {dom} -> {ip_show} ({tag})")
        dns_vs_doh.append({"domain": dom, "systemIps": ips, "dohIps": doh_ips, "dohSource": doh_src, "status": cmp_status, "note": tag})
    except Exception:
        doh_note = f" (DoH {doh_src}: {', '.join(doh_ips[:2])})" if doh_ok else ""
        dns_lines.append(f"  {dom} -> не резолвится{doh_note}")
        dns_vs_doh.append({"domain": dom, "systemIps": [], "dohIps": doh_ips, "dohSource": doh_src, "status": "system_fail" if doh_ok else "fail", "note": f"не резолвится{doh_note}"})

# Реальный DNS-резолвер (whoami.akamai.net) + DoT/DoH (systemd-resolved и политики браузеров)
import glob, subprocess
resolver_ip = None
try:
    resolver_ip = socket.getaddrinfo("whoami.akamai.net", None, socket.AF_INET)[0][4][0]
except Exception:
    pass
vpn_on = os.environ.get("Z_VPN_ON", "0") == "1"
dns_provider = None
if resolver_ip:
    if resolver_ip.startswith(("1.1.1.", "1.0.0.", "104.23.", "162.158.", "162.159.", "172.64.", "172.65.", "172.66.", "172.67.", "172.68.", "172.69.", "172.70.", "172.71.")):
        dns_provider = "Cloudflare DNS"
    elif resolver_ip.startswith(("8.8.8.", "8.8.4.", "74.125.", "142.250.", "172.217.", "172.253.", "209.85.")):
        dns_provider = "Google DNS"
    elif resolver_ip.startswith(("9.9.9.", "149.112.112.")):
        dns_provider = "Quad9 DNS"
    elif resolver_ip.startswith(("77.88.8.", "213.180.193.", "213.180.204.")):
        dns_provider = "Яндекс DNS"
    elif resolver_ip.startswith(("208.67.220.", "208.67.222.")):
        dns_provider = "OpenDNS"
if resolver_ip:
    if vpn_on and https_ip:
        rp = ".".join(resolver_ip.split(".")[:3])
        ep = ".".join(https_ip.split(".")[:3])
        if resolver_ip == https_ip or rp == ep:
            resolver_note = f"{resolver_ip} (совпадает с выходом VPN)"
        elif dns_provider:
            resolver_note = f"{resolver_ip} ({dns_provider}; выход VPN: {https_ip})"
        else:
            resolver_note = f"{resolver_ip} (отличается от выхода VPN {https_ip} - сверь провайдера DNS)"
    else:
        resolver_note = f"{resolver_ip} ({dns_provider})" if dns_provider else resolver_ip
else:
    resolver_note = "не определился (нет ответа whoami.akamai.net)"

dot_info = []
try:
    rc = subprocess.run(["resolvectl", "status"], capture_output=True, text=True, timeout=2)
    if rc.returncode == 0:
        for line in rc.stdout.splitlines():
            if "DNSOverTLS" in line or "DNSSEC:" in line:
                t = line.strip()
                if t not in dot_info:
                    dot_info.append(t)
except Exception:
    pass
for fwd in ("dnscrypt-proxy", "stubby", "cloudflared"):
    try:
        rc = subprocess.run(["pgrep", "-x", fwd], capture_output=True, timeout=1)
        if rc.returncode == 0:
            dot_info.append(f"{fwd}=running")
    except Exception:
        pass
br_doh = []
for pfile in glob.glob("/etc/opt/chrome/policies/managed/*.json") + glob.glob("/etc/chromium/policies/managed/*.json"):
    try:
        pd = json.load(open(pfile, encoding="utf-8", errors="ignore"))
        if "DnsOverHttpsMode" in pd:
            br_doh.append(f"{os.path.basename(pfile)}={pd['DnsOverHttpsMode']}")
    except Exception:
        pass
if os.path.isfile("/etc/firefox/policies/policies.json"):
    try:
        fd = json.load(open("/etc/firefox/policies/policies.json", encoding="utf-8", errors="ignore"))
        doh_cfg = (fd.get("policies") or {}).get("DNSOverHTTPS")
        if isinstance(doh_cfg, dict) and "Enabled" in doh_cfg:
            br_doh.append(f"Firefox={'on' if doh_cfg['Enabled'] else 'off'}")
    except Exception:
        pass
doh_os_text = "; ".join(dot_info[:3]) if dot_info else "авто / н/д"
doh_br_text = ", ".join(br_doh) if br_doh else "по умолчанию"

dns_extra = [
    f"  Резолвер (whoami):  {resolver_note}",
    f"  DoH/DoT (ОС / бр.): {doh_os_text} / {doh_br_text}",
]

# Реальное сравнение «до / после» со снимком baseline.json
base_path = os.path.expanduser(os.environ.get("Z_BASE", ""))
base_saved_at = None
base_diff = []
if base_path and os.path.isfile(base_path):
    try:
        b = json.load(open(base_path, encoding="utf-8", errors="ignore"))
        base_saved_at = b.get("savedAt")
        checks = [
            ("Файл /etc/hosts", "hostsHash", os.environ.get("Z_HH", ""), "changed"),
            ("Прокси desktop", "proxyMode", os.environ.get("Z_PM", "none"), "changed"),
            ("Env-прокси", "envProxy", os.environ.get("Z_EP", "none"), "changed"),
            ("DNS", "dns", os.environ.get("Z_DNS", ""), "changed"),
            ("TUN/WG-интерфейсы", "tunIfaces", os.environ.get("Z_TUN", "none"), "changed"),
            ("Маршруты", "routeInfo", os.environ.get("Z_RT", "ok"), "changed"),
            ("ip rule", "ipRules", os.environ.get("Z_IR", "none"), "changed"),
            ("nftables", "nft", os.environ.get("Z_NFT", "none"), "changed"),
            ("iptables mangle", "iptables", os.environ.get("Z_IPT", "none"), "changed"),
            ("Root CA (/usr/local)", "customCa", os.environ.get("Z_CA", "clean"), "conflict"),
            ("Процессы VPN/обхода", "vpnProcs", os.environ.get("Z_VP", "none"), "changed"),
        ]
        for lbl, key, cur_val, sev in checks:
            if key in b and str(b[key]) != str(cur_val):
                st = sev if (key != "customCa" or cur_val != "clean") else "changed"
                base_diff.append({"label": lbl, "before": str(b[key]), "after": str(cur_val), "status": st})
    except Exception:
        pass

ya_ok, ya_ms = http_ok("https://ya.ru")
gu_ok, gu_ms = http_ok("https://www.gosuslugi.ru")
st_ok, st_ms = http_ok("https://store.steampowered.com")
gh_ok, gh_ms = http_ok("https://github.com")
dgw_ok, dgw_ms = http_ok("https://discord.com/api/v10/gateway")
dws_ok, _ = tls_ok("gateway.discord.gg", 443)
dmd_ok, dmd_ms = tls_ok("latency.discord.media", 443)
rtc_ok = bool(dgw_ok and dws_ok and dmd_ok and ok_s)

quic_ok, quic_ms = False, None
qs = None
try:
    qs = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    qs.settimeout(2.0)
    qpkt = bytearray(1200)
    qpkt[0] = 0xC0; qpkt[4] = 0x01; qpkt[5] = 0x08
    qpkt[6:14] = os.urandom(8)
    t_q = time.time()
    qs.sendto(bytes(qpkt), ("1.1.1.1", 443))
    qresp, _ = qs.recvfrom(1500)
    if qresp:
        quic_ok = True
        quic_ms = int((time.time() - t_q) * 1000)
except Exception:
    pass
finally:
    if qs is not None:
        try:
            qs.close()
        except Exception:
            pass

doh_reach, doh_ep = False, ""
for durl, dhost in [("https://dns.google/resolve?name=ya.ru&type=A", "dns.google"), ("https://cloudflare-dns.com/dns-query?name=ya.ru&type=A", "cloudflare-dns.com")]:
    try:
        req = urllib.request.Request(durl, headers={"Accept": "application/dns-json", "User-Agent": "zond/1.3"})
        with urllib.request.urlopen(req, timeout=2.5) as r:
            if r.status == 200:
                doh_reach = True
                doh_ep = dhost
                break
    except Exception:
        pass

collateral = [
    {"service": "Яндекс", "category": "gov", "directOk": True, "currentOk": ya_ok, "latencyMs": ya_ms, "note": "Базовый РФ-доступ"},
    {"service": "Госуслуги", "category": "gov", "directOk": True, "currentOk": gu_ok, "latencyMs": gu_ms, "note": "Госсервис"},
    {"service": "Steam Store", "category": "gaming", "directOk": True, "currentOk": st_ok, "latencyMs": st_ms, "note": "Игровой магазин"},
    {"service": "GitHub", "category": "media", "directOk": True, "currentOk": gh_ok, "latencyMs": gh_ms, "note": "Репозитории"},
    {"service": "Discord API", "category": "voice", "directOk": True, "currentOk": dgw_ok, "latencyMs": dgw_ms, "note": "Gateway HTTPS"},
    {"service": "Discord Media", "category": "voice", "directOk": True, "currentOk": dmd_ok, "latencyMs": dmd_ms, "note": "TLS 443 latency.discord.media"},
]

print(json.dumps({
    "stunOk": ok_s, "stunSrc": src, "stunMs": sms,
    "udpLeak": udp_leak, "leakNote": leak_note,
    "dnsSinkhole": dns_sinkhole, "dnsSpoofWarn": dns_spoof_warn, "dnsLines": dns_lines,
    "dnsVsDoh": dns_vs_doh,
    "dnsExtra": dns_extra,
    "dnsResolver": {"resolverIp": resolver_ip, "httpsExitIp": https_ip, "dohOs": doh_os_text, "dohBrowsers": doh_br_text, "note": resolver_note},
    "baseSavedAt": base_saved_at, "baseDiff": base_diff,
    "rtcOk": rtc_ok, "rtcSummary": f"gateway={dgw_ok}, ws443={dws_ok}, media443={dmd_ok}, stun={ok_s}",
    "quicOk": quic_ok, "quicMs": quic_ms,
    "dohReach": doh_reach, "dohEp": doh_ep,
    "collateral": collateral,
}, ensure_ascii=False))
PYEOF
    )"
    if [ -n "${py_out}" ]; then
      eval "$(PYTHON_OUT="${py_out}" python3 - <<'PYEOF'
import json, os, shlex
d = json.loads(os.environ["PYTHON_OUT"])
print("UDP_STUN_OK=" + ("true" if d["stunOk"] else "false"))
print("DISCORD_RTC_OK=" + ("true" if d["rtcOk"] else "false"))
print("QUIC_OK=" + ("true" if d.get("quicOk") else "false"))
print("DOH_REACH_OK=" + ("true" if d.get("dohReach") else "false"))
print("DNS_LEAK=" + ("true" if (d["dnsSinkhole"] or d["udpLeak"]) else "false"))
print("HAS_LEAK_FAIL=" + ("1" if (d["dnsSinkhole"] or d["udpLeak"]) else "0"))
sl = f"  UDP STUN:     {'OK' if d['stunOk'] else 'НЕТ ОТВЕТА'}" + (f" ({d['stunMs']} ms)" if d['stunMs'] is not None else "") + f"  [{d['stunSrc']}]"
print("STUN_LINE=" + shlex.quote(sl))
print("WEBRTC_LINE=" + shlex.quote("  WebRTC/UDP:   " + d["leakNote"]))
print("RTC_LINE=" + shlex.quote(f"  Discord RTC:  {'OK' if d['rtcOk'] else 'ПРОБЛЕМА'}  ({d['rtcSummary']})"))
ql = f"  QUIC UDP 443: OK ({d['quicMs']} ms)" if d.get("quicOk") else "  QUIC UDP 443: НЕТ ОТВЕТА (UDP 443 может быть зарезан)"
print("QUIC_LINE=" + shlex.quote(ql))
dl_doh = f"  DoH (HTTPS):  OK ({d.get('dohEp')})" if d.get("dohReach") else "  DoH (HTTPS):  НЕДОСТУПЕН (dns.google / cloudflare-dns.com)"
print("DOH_LINE=" + shlex.quote(dl_doh))
print("UDP_NOTE=" + shlex.quote(f"STUN: {d['stunSrc']}. WebRTC/UDP: {d['leakNote']}"))
print("DNS_CHECK_TEXT=" + shlex.quote("\n".join(d["dnsLines"] + d["dnsExtra"])))
print("DNS_VS_DOH_JSON=" + shlex.quote(json.dumps(d.get("dnsVsDoh", []), ensure_ascii=False)))
print("DNS_SPOOF_WARN=" + ("1" if d.get("dnsSpoofWarn") else "0"))
print("DNS_RESOLVER_JSON=" + shlex.quote(json.dumps(d["dnsResolver"], ensure_ascii=False)))
print("BASE_SAVED_AT=" + shlex.quote(d["baseSavedAt"] or ""))
print("BASE_DIFF_JSON=" + shlex.quote(json.dumps(d["baseDiff"], ensure_ascii=False)))
bd_lines = []
for bd in d["baseDiff"]:
    tag = "[!]" if bd["status"] == "conflict" else "[~]"
    bd_lines.append(f"  {tag} {bd['label']:<22} {bd['before']} -> {bd['after']}")
print("BASE_DIFF_TEXT=" + shlex.quote("\n".join(bd_lines)))
col_lines = []
for c in d["collateral"]:
    ms = f"{c['latencyMs']} ms" if c["latencyMs"] is not None else "-"
    st = "OK" if c["currentOk"] else "НЕ ОТВЕЧАЕТ"
    col_lines.append(f"  {c['service']:<14} {st:<11} {ms}")
print("COLLATERAL_TEXT=" + shlex.quote("\n".join(col_lines)))
print("COLLATERAL_JSON=" + shlex.quote(json.dumps(d["collateral"], ensure_ascii=False)))
PYEOF
      )"
      if [ "${HAS_LEAK_FAIL}" -eq 1 ]; then
        stop_dots "[2/2] DNS, сервисы, UDP STUN и Discord RTC" 0 "утечка или подмена DNS"
      elif [ "${DNS_SPOOF_WARN:-0}" -eq 1 ]; then
        stop_dots "[2/2] DNS, сервисы, UDP STUN и Discord RTC" 0 "расхождение DNS с DoH"
      elif [ "${UDP_STUN_OK}" != "true" ] || [ "${DISCORD_RTC_OK}" != "true" ]; then
        stop_dots "[2/2] DNS, сервисы, UDP STUN и Discord RTC" 0 "есть недоступные проверки"
      else
        stop_dots "[2/2] DNS, сервисы, UDP STUN и Discord RTC" 1
      fi
    else
      stop_dots "[2/2] DNS, сервисы, UDP STUN и Discord RTC" 0 "нет ответа"
    fi
  fi

  OS_VER="$(grep '^PRETTY_NAME=' /etc/os-release 2>/dev/null | cut -d= -f2- | tr -d '"' | tr -d '\\' || true)"
  [ -z "${OS_VER}" ] && OS_VER="$(uname -sr 2>/dev/null || echo unknown)"
  DNS_LIST_SAFE="$(printf '%s' "${DNS_LIST}" | tr -d '"\\')"
  HOSTS_STATUS="ok"; [ "${HOSTS_HIJACK:-0}" -gt 0 ] && HOSTS_STATUS="changed"
  PROXY_STATUS="ok"; [ "${PROXY_MODE}" != "none" ] && PROXY_STATUS="changed"
  NFT_STATUS_FLAG="ok"; [ "${NFT_STATUS}" != "none" ] && NFT_STATUS_FLAG="changed"
  ZOMBIE_JSON="[]"
  HAS_ZOMBIE=0
  if [ "${HOSTS_HIJACK:-0}" -gt 0 ] || ([ "${PROXY_MODE}" != "none" ] && [ "${PORTS_JSON}" = "[]" ]) || [ "${NFT_STATUS}" != "none" ] || [ "${IPT_STATUS}" != "none" ] || [ "${HAS_STEALER_FLAG}" -eq 1 ] || [ "${HAS_LEAK_FAIL}" -eq 1 ]; then
    HAS_ZOMBIE=1
    local z_parts=""
    [ "${HOSTS_HIJACK:-0}" -gt 0 ] && z_parts="${z_parts}${z_parts:+,}\"Подмена доменов в /etc/hosts\""
    [ "${PROXY_MODE}" != "none" ] && [ "${PORTS_JSON}" = "[]" ] && z_parts="${z_parts}${z_parts:+,}\"Зомби-прокси GNOME/desktop\""
    [ "${NFT_STATUS}" != "none" ] && z_parts="${z_parts}${z_parts:+,}\"Активные правила nftables\""
    [ "${IPT_STATUS}" != "none" ] && z_parts="${z_parts}${z_parts:+,}\"Правила iptables mangle\""
    [ "${HAS_STEALER_FLAG}" -eq 1 ] && z_parts="${z_parts}${z_parts:+,}\"Локальные признаки подмены/стиллера\""
    [ "${HAS_LEAK_FAIL}" -eq 1 ] && z_parts="${z_parts}${z_parts:+,}\"Утечка UDP/WebRTC или подмена DNS\""
    ZOMBIE_JSON="[${z_parts}]"
  fi

  echo ""
  echo "================ ИТОГ ================"
  if [ "${HAS_ZOMBIE}" -eq 1 ] || [ "${LAN_EXPOSED}" -eq 1 ]; then
    echo "Найдены реальные хвосты, утечка UDP/WebRTC или признаки подмены — проверь строки [!] ниже (откат: пункт 5)."
  elif [ "${STREAM_BROKEN}" -eq 1 ]; then
    echo "Поток обрывается — похоже на фильтрацию или сбой маршрута."
  elif [ "${VPN_DETECTED}" -eq 1 ]; then
    echo "Локальных поломок не найдено. Активен VPN/TUN (${VPN_PROCS}) — для проверки провайдера выключи его."
  else
    echo "Локальных поломок и зомби-хвостов не найдено, поток до 2 МБ прошёл."
  fi

  AMNEZIA_ON=0
  if echo "${VPN_PROCS} ${TUN_IFACES}" | grep -qi 'amnezia'; then AMNEZIA_ON=1; fi

  echo ""
  echo "[Что сейчас включено]"
  printf '  %-14s %s\n' "DNS" "${DNS_LIST_SAFE}"
  [ "${PROXY_MODE}" != "none" ] || [ "${ENV_PROXY}" != "none" ] && printf '  %-14s ВКЛ (desktop=%s; env=%s)\n' "Прокси" "${PROXY_MODE}" "${ENV_PROXY}"
  [ "${ZAPRET_ON}" -eq 1 ] && printf '  %-14s ВКЛ (nftables=%s, iptables=%s)\n' "zapret" "${NFT_STATUS}" "${IPT_STATUS}"
  [ "${BYEDPI_ON}" -eq 1 ] && printf '  %-14s ВКЛ (ciadpi)\n' "ByeDPI"
  [ "${AMNEZIA_ON}" -eq 1 ] && printf '  %-14s ВКЛ\n' "AmneziaWG"
  if [ "${VPN_DETECTED}" -eq 1 ]; then
    printf '  %-14s ВКЛ (%s / %s)%s\n' "VPN / TUN" "${VPN_PROCS}" "${TUN_IFACES}" "$( [ "${IPV6_LEAK}" = "true" ] && echo '  [!] IPv6-маршрут' )"
  elif [ "${PROXY_MODE}" = "none" ] && [ "${ENV_PROXY}" = "none" ] && [ "${ZAPRET_ON}" -eq 0 ] && [ "${BYEDPI_ON}" -eq 0 ] && [ "${AMNEZIA_ON}" -eq 0 ]; then
    echo "  (прокси, обход и VPN выключены)"
  fi

  if command -v python3 >/dev/null 2>&1; then
    echo ""
    echo "[Статус компонентов]"
    Z_PM="${PROXY_MODE}" Z_EP="${ENV_PROXY}" Z_ZAP="${ZAPRET_ON}" Z_BYE="${BYEDPI_ON}" \
    Z_AMZ="${AMNEZIA_ON}" Z_VPN="${VPN_DETECTED}" Z_CA="${CUSTOM_CA}" Z_LAN="${LAN_EXPOSED}" \
    Z_NFT="${NFT_STATUS}" Z_IPT="${IPT_STATUS}" python3 - <<'PYEOF'
import os
on_c = ["DNS"]
off_c = []
none_c = []
if os.environ.get("Z_AMZ") == "1": on_c.append("AmneziaWG")
else: none_c.append("AmneziaWG")
if os.environ.get("Z_VPN") == "1": on_c.append("VPN / TUN")
else: none_c.append("VPN / TUN")
if os.environ.get("Z_ZAP") == "1": on_c.append("zapret")
else: none_c.append("zapret")
if os.environ.get("Z_BYE") == "1": on_c.append("ByeDPI")
else: none_c.append("ByeDPI")
if os.environ.get("Z_PM", "none") != "none": on_c.append("Прокси desktop")
else: off_c.append("Прокси desktop")
if os.environ.get("Z_EP", "none") != "none": on_c.append("Env-прокси")
else: off_c.append("Env-прокси")
if os.environ.get("Z_NFT", "none") != "none": on_c.append("nftables")
else: off_c.append("nftables")
if os.environ.get("Z_IPT", "none") != "none": on_c.append("iptables mangle")
else: off_c.append("iptables mangle")
if os.environ.get("Z_CA", "clean") != "clean": on_c.append("Чужой Root CA")
else: none_c.append("Чужой Root CA")
if os.environ.get("Z_LAN") == "1": on_c.append("LAN-порты")
else: none_c.append("LAN-порты")
print(f"  {'ВКЛ':<20} {'ВЫКЛ':<20} {'НЕТ'}")
rows = max(len(on_c), len(off_c), len(none_c))
for i in range(rows):
    c1 = on_c[i] if i < len(on_c) else ""
    c2 = off_c[i] if i < len(off_c) else ""
    c3 = none_c[i] if i < len(none_c) else ""
    print(f"  {c1:<20} {c2:<20} {c3}")
PYEOF
  fi

  echo ""
  echo "[Проверка активного VPN / сервера (стиллер / MitM)]"
  if [ -z "${VPN_AUDIT_TEXT}" ]; then
    echo "  Активных процессов VPN / прокси / обхода не найдено."
  else
    printf '%b' "${VPN_AUDIT_TEXT}"
  fi
  if [ "${HAS_STEALER_FLAG}" -eq 1 ]; then
    printf '%b' "${STEALER_FLAGS}"
  else
    echo "  [ok] Локальных признаков стиллера/MitM не найдено."
  fi
  echo "  Примечание: по IP нельзя узнать, ведёт ли чужой VPS логи - сверь адреса со своим сервером."

  echo ""
  echo "[Сеть и зомби-хвосты]"
  printf '  /etc/hosts              SHA:%s (%s стр., подмен: %s)\n' "${HOSTS_HASH}" "${HOSTS_LINES}" "${HOSTS_HIJACK}"
  printf '  Прокси desktop          %s\n' "${PROXY_MODE}"
  printf '  Env-прокси              %s\n' "${ENV_PROXY}"
  printf '  DNS                     %s\n' "${DNS_LIST_SAFE}"
  printf '  TUN/WG-интерфейсы       %s\n' "${TUN_IFACES}"
  printf '  Маршруты                %s\n' "${ROUTE_INFO}"
  printf '  ip rule                 %s\n' "${IP_RULES}"
  printf '  nftables / iptables     %s | %s\n' "${NFT_STATUS}" "${IPT_STATUS}"
  printf '  Root CA (/usr/local)    %s\n' "${CUSTOM_CA}"

  echo ""
  if [ -n "${BASE_SAVED_AT}" ]; then
    echo "[Сравнение со снимком (${BASE_SAVED_AT%T*})]"
    if [ -n "${BASE_DIFF_TEXT}" ]; then
      echo "${BASE_DIFF_TEXT}"
    else
      echo "  [ok] Изменений с момента снимка не найдено."
    fi
  else
    echo "[Сравнение со снимком]"
    echo "  Снимок не найден — запусти пункт 2 до правок, чтобы видеть «до / после»."
  fi

  echo ""
  echo "[Локальные прокси-порты]"
  if [ -z "${PORTS_TEXT}" ]; then
    echo "  нет"
  else
    printf '%b' "${PORTS_TEXT}"
  fi

  echo ""
  echo "[Поток, UDP STUN и Discord RTC]"
  echo "${STREAM_TEXT}"
  echo "${STUN_LINE}"
  echo "${WEBRTC_LINE}"
  echo "${RTC_LINE}"
  echo "${QUIC_LINE}"
  echo "${DOH_LINE}"
  echo "  Удержание 3 мин: запустится следом в пункте 1 (или --long-stream)"

  if [ -n "${DNS_CHECK_TEXT}" ]; then
    echo ""
    echo "[DNS и утечка мимо VPN]"
    echo "${DNS_CHECK_TEXT}"
  fi
  if [ -n "${COLLATERAL_TEXT}" ]; then
    echo ""
    echo "[Сервисы]"
    echo "${COLLATERAL_TEXT}"
  fi

  local out_dir out_file
  out_dir="$(zond_out_dir)"
  out_file="${out_dir}/zond-report.json"

  cat > "${out_file}" <<EOF
{
  "schemaVersion": "1.2",
  "platform": "linux",
  "osVersion": "$(zond_json_esc "${OS_VER}")",
  "createdAt": "$(date -Iseconds)",
  "diff": [
    { "area": "hosts", "label": "Файл /etc/hosts", "before": "снимок", "after": "SHA:${HOSTS_HASH} (${HOSTS_LINES} стр., подмен: ${HOSTS_HIJACK})", "status": "${HOSTS_STATUS}", "culpritHint": "Сравните с ~/.zond/backup/hosts." },
    { "area": "proxy", "label": "Системный прокси", "before": "none", "after": "$(zond_json_esc "${PROXY_MODE}")", "status": "${PROXY_STATUS}", "culpritHint": "Если клиент закрыт, сбросьте режим на none." },
    { "area": "dns", "label": "DNS (/etc/resolv.conf)", "before": "auto", "after": "$(zond_json_esc "${DNS_LIST_SAFE}")", "status": "ok", "culpritHint": "Проверьте отсутствие чужого локального DNS." },
    { "area": "routes", "label": "Маршруты / интерфейсы", "before": "ok", "after": "$(zond_json_esc "${ROUTE_INFO}; TUN: ${TUN_IFACES}")", "status": "ok", "culpritHint": "Проверьте split-маршруты и хвосты wg/tun." },
    { "area": "firewall", "label": "nftables / iptables", "before": "none", "after": "$(zond_json_esc "${NFT_STATUS} / ${IPT_STATUS}")", "status": "${NFT_STATUS_FLAG}", "culpritHint": "Остановите zapret перед полным сбросом." }
  ],
  "openPorts": ${PORTS_JSON},
  "dnsLeak": ${DNS_LEAK},
  "ipv6Leak": ${IPV6_LEAK},
  "streamTest": {
    "target": "cloudflare-2mb-stream",
    "stages": ${STAGE_JSON},
    "tenMinuteDrop": null,
    "udpStunOk": ${UDP_STUN_OK},
    "discordRtcOk": ${DISCORD_RTC_OK},
    "quicUdp443Ok": ${QUIC_OK},
    "dohReachable": ${DOH_REACH_OK},
    "udpNote": "$(zond_json_esc "${UDP_NOTE}")"
  },
  "collateral": ${COLLATERAL_JSON},
  "antiCheats": [],
  "zombieComponents": ${ZOMBIE_JSON},
  "dnsResolver": ${DNS_RESOLVER_JSON},
  "dnsVsDoh": ${DNS_VS_DOH_JSON:-[]},
  "baselineDiff": ${BASE_DIFF_JSON}
}
EOF

  echo ""
  echo "[zond] Отчёт сохранён: ${out_file}"
}

zond_scan() {
  local target="${1:-}"
  target="${target#\"}"; target="${target%\"}"
  target="${target#\'}"; target="${target%\'}"
  if [ "${target#~/}" != "${target}" ]; then
    target="${HOME}/${target#~/}"
  fi
  if [ -z "${target}" ] || [ ! -e "${target}" ]; then
    echo "[zond] Путь не найден: ${target}"
    return 1
  fi
  echo ""
  local tmp_zip_dir=""
  local scan_root="${target}"
  if [ -f "${target}" ] && printf '%s' "${target}" | grep -qi '\.zip$'; then
    if command -v python3 >/dev/null 2>&1; then
      tmp_zip_dir="$(mktemp -d 2>/dev/null || true)"
      if [ -n "${tmp_zip_dir}" ]; then
        if python3 - "${target}" "${tmp_zip_dir}" <<'PYEOF'
import os, sys, zipfile
zpath, outdir = sys.argv[1], os.path.abspath(sys.argv[2])
MAX_FILE_BYTES = 64 * 1024 * 1024
MAX_TOTAL_BYTES = 256 * 1024 * 1024
total_bytes = 0
with zipfile.ZipFile(zpath, "r") as zf:
    for i, info in enumerate(zf.infolist()):
        if info.is_dir():
            continue
        if i >= 300:
            print("[zond] В архиве больше 300 файлов — проверены первые 300.")
            break
        dest = os.path.abspath(os.path.join(outdir, info.filename))
        if not dest.startswith(outdir + os.sep):
            print(f"  [!] Попытка Zip-Slip в пути: {info.filename}")
            continue
        if info.file_size > MAX_FILE_BYTES or total_bytes + info.file_size > MAX_TOTAL_BYTES:
            print(f"  [!] Файл пропущен (защита от Zip-бомбы, лимит 64 МБ/файл, 256 МБ всего): {info.filename}")
            continue
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        written = 0
        with zf.open(info, "r") as src, open(dest, "wb") as dst:
            while True:
                chunk = src.read(65536)
                if not chunk:
                    break
                written += len(chunk)
                if written > MAX_FILE_BYTES or total_bytes + written > MAX_TOTAL_BYTES:
                    print(f"  [!] Прервана распаковка (Zip-бомба): {info.filename}")
                    break
                dst.write(chunk)
        total_bytes += written
PYEOF
        then
          scan_root="${tmp_zip_dir}"
          echo "[zond] Архив безопасно распакован во временную папку для статической проверки (без запуска)."
        fi
      fi
    else
      echo "[zond] Для распаковки .zip нужен python3 — проверяю только сам файл."
    fi
  fi

  local count=0
  local hits=0
  while IFS= read -r f; do
    count=$((count + 1))
    local fhash
    fhash="$(sha256sum "${f}" | awk '{print $1}')"
    echo "[FILE] ${f}  SHA256:${fhash}"
    if printf '%s' "${f}" | grep -qiE '\.(pdf|txt|doc|docx|png|jpg|zip|rar)\.(exe|msi|scr|bat|cmd|ps1|vbs|hta|js|lnk|pif|sh|elf|run)$'; then
      hits=$((hits + 1))
      echo "  [!] Двойное расширение файла — маскировка под документ/архив!"
    fi
    if [ -x "${f}" ] || printf '%s' "${f}" | grep -qiE '\.(exe|dll|sys|elf|bin|so|AppImage)$'; then
      echo "  VT: https://www.virustotal.com/gui/file/${fhash}"
    fi
    local fsize=0
    fsize="$(wc -c < "${f}" 2>/dev/null || echo 0)"
    if [ "${fsize:-0}" -gt 2097152 ]; then
      echo "  [i] Файл > 2 МБ — текстовые эвристики пропущены."
      continue
    fi
    for rule in \
      "Установка Root CA / Минцифры|update-ca-certificates|/usr/local/share/ca-certificates/|trust[[:space:]]+anchor|russian trusted (root|sub)|mincifry|mincomsvyaz|минкомсвязь|минцифр|Сторонний Root CA (в т.ч. НУЦ Минцифры) позволяет перехватывать HTTPS." \
      "Вебхук Discord|webhooks/[0-9]{10,}|Так часто отправляют украденные данные в Discord-канал." \
      "Telegram-бот|api\.telegram\.org/bot[0-9]+:|Через бот API часто отправляют файлы." \
      "Запуск кода из сети|curl[[:space:]].*\|[[:space:]]*(sudo[[:space:]]+)?(ba|z)?sh|wget[[:space:]].*\|[[:space:]]*(ba|z)?sh|Скачивает и сразу выполняет внешний скрипт." \
      "Base64-декодирование|base64[[:space:]]+-d|Может скрывать реальную команду." \
      "Временные хостинги / Discord CDN|cdn\.discordapp\.com/attachments|pastebin\.com/raw|catbox\.moe|gofile\.io|transfer\.sh|\.workers\.dev/|Официальные релизы раздаются на GitHub Releases." \
      "Запуск из /tmp или /dev/shm|(/tmp/|/dev/shm/|/var/tmp/).*chmod[[:space:]]+\+x|chmod[[:space:]]+\+x[[:space:]]+(/tmp/|/dev/shm/|/var/tmp/)|Сохраняет и делает исполняемым файл во временном каталоге." \
      "Автозапуск (cron / systemd)|crontab[[:space:]]+-[el]|/etc/systemd/system/|systemctl[[:space:]]+enable|Закрепление в системе." \
      "Прокси открыт в сеть|0\.0\.0\.0:(1080|10808|7890|2080)|(-i|--ip)[[:space:]]+0\.0\.0\.0\b|Порт доступен не только на localhost." \
      "Известный фейк / C2 SalatStealer|loop-uh\.zapret|loop-uh/zapret|censorliber|flowseai/|boi-van/zapret|sa1atik\.cn|salator\.es|wruser\.org|websalat\.top|wrat\.in|cazar\.cc|javaupdate\.vbs|Совпадает с именами поддельных форков или C2-инфраструктурой SalatStealer/WebRAT." \
      "Опасный вызов в Lua-стратегии (zapret2)|\b(os\.execute|io\.popen|package\.loadlib|ffi\.load|ffi\.C)\b|Lua-стратегия для zapret2 пытается выполнить системную команду или загрузить нативную библиотеку."
    do
      local label="${rule%%|*}"
      local rest="${rule#*|}"
      local note="${rest##*|}"
      local regex="${rest%|*}"
      local matches
      matches="$(grep -nEI "${regex}" "${f}" 2>/dev/null || true)"
      if [ -n "${matches}" ]; then
        while IFS= read -r line; do
          hits=$((hits + 1))
          echo "  [!] ${label} — строка ${line}"
          echo "      Что это: ${note}"
        done <<< "${matches}"
      fi
    done
  done < <(find "${scan_root}" -type f)
  if [ -n "${tmp_zip_dir}" ] && [ -d "${tmp_zip_dir}" ]; then
    rm -rf "${tmp_zip_dir}"
  fi
  echo ""
  echo "[zond] Проверено файлов: ${count}, совпадений: ${hits}"
  if [ "${hits}" -gt 0 ]; then
    echo "  Скрипт ничего не запускает — просто подсвечивает строки для ручной проверки."
    echo "  Если проверял сам zond-linux.sh, совпадения внутри списка правил — это его же проверки."
  fi
}

zond_rollback() {
  echo ""
  local confirm_rb=""
  read -r -p "Сбросить прокси GNOME, остановить zapret/nfqws/tpws, очистить DNS и восстановить /etc/hosts? (y/N): " confirm_rb
  case "${confirm_rb}" in
    y|Y|д|Д) ;;
    *) echo "[zond] Откат отменён."; return 0 ;;
  esac
  echo "[zond] Сброс системного прокси GNOME..."
  command -v gsettings >/dev/null 2>&1 && gsettings set org.gnome.system.proxy mode 'none' 2>/dev/null || true

  echo "[zond] Остановка служб zapret / nfqws / tpws..."
  sudo systemctl stop zapret nfqws tpws 2>/dev/null || true
  sudo nft delete table inet zapret 2>/dev/null || true

  echo "[zond] Очистка кэша DNS..."
  sudo resolvectl flush-caches 2>/dev/null || sudo systemd-resolve --flush-caches 2>/dev/null || true

  if [ -f "${BACKUP_DIR}/hosts" ]; then
    sudo cp "${BACKUP_DIR}/hosts" /etc/hosts
    echo "[zond] /etc/hosts восстановлен из снимка."
  else
    echo "[zond] Снимка /etc/hosts нет — файл оставлен как есть."
  fi
  echo "[zond] Откат завершён."
}

zond_deep_scan() {
  local out_dir out_file
  out_dir="$(zond_out_dir)"
  out_file="${out_dir}/zond-deep-report.json"
  echo ""
  echo "[zond] Глубокая проверка системы (только чтение, ничего не удаляется и не запускается)..."
  if [ "$(id -u)" -ne 0 ]; then
    echo "  Совет: без sudo часть процессов других пользователей и сокетов может быть скрыта."
  fi
  if ! command -v python3 >/dev/null 2>&1; then
    echo "  [!] python3 не найден — установи python3 для глубокой проверки."
    return 1
  fi
  Z_OUT="${out_file}" python3 - <<'PYEOF'
import datetime, glob, ipaddress, json, os, re, shutil, stat, subprocess, time

out_file = os.environ["Z_OUT"]
home = os.path.expanduser("~")
now = time.time()
cutoff = now - 14 * 86400

def is_public_ip(ip_s):
    ip_s = ip_s.strip("[]")
    if "%" in ip_s:
        ip_s = ip_s.split("%", 1)[0]
    try:
        ip = ipaddress.ip_address(ip_s)
        return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified)
    except Exception:
        return False

def parse_host_port(addr):
    addr = addr.strip()
    if addr.startswith("[") and "]:" in addr:
        h, p = addr[1:].rsplit("]:", 1)
        return h, int(p) if p.isdigit() else 0
    if ":" in addr:
        h, p = addr.rsplit(":", 1)
        return h, int(p) if p.isdigit() else 0
    return addr, 0

risky_dir_re = re.compile(r"^(/tmp/|/var/tmp/|/dev/shm/|/run/user/)")
hidden_home_re = re.compile(r"^" + re.escape(home) + r"/\.[^/]+/")
benign_hidden_re = re.compile(r"^" + re.escape(home) + r"/\.(local|nvm|cargo|rustup|vscode|vscode-server|pyenv|rbenv|sdkman|volta|config)/")
susp_cmd_re = re.compile(r"(curl\s+.*\|\s*(sudo\s+)?(ba|z)?sh|wget\s+.*\|\s*(sudo\s+)?(ba|z)?sh|base64\s+-d|/dev/tcp/|\bnc\s+-e\b|bash\s+-i|python3?\s+-c\s+.*(urllib|requests|socket).*(exec|eval)|api\.telegram\.org/bot)", re.I)
remote_re = re.compile(r"^(anydesk|teamviewer|rustdesk|x11vnc|vnc|vino|sshd|frpc|ngrok|chisel|cloudflared)", re.I)
bad_ports = {4444, 5555, 1337, 6666, 6667, 9001, 31337, 12345, 2222}

# 1. Сеть (ss)
est_by_pid = {}
ext_conns = []
listen_open = []
if shutil.which("ss"):
    try:
        raw = subprocess.check_output(["ss", "-tunap"], text=True, stderr=subprocess.DEVNULL, timeout=5)
    except Exception:
        raw = ""
    seen_listen = set()
    for line in raw.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 6:
            continue
        state = parts[1]
        local = parts[4]
        peer = parts[5]
        proc_col = " ".join(parts[6:]) if len(parts) > 6 else ""
        pm = re.search(r'"([^"]+)",pid=(\d+)', proc_col)
        pname = pm.group(1) if pm else "unknown"
        pid = int(pm.group(2)) if pm else 0
        if state == "ESTAB":
            ph, pp = parse_host_port(peer)
            if is_public_ip(ph):
                ep = f"{ph}:{pp}"
                est_by_pid.setdefault(pid, set()).add(ep)
                ext_conns.append((pname, pid, ep, pp in bad_ports))
        elif state == "LISTEN":
            lh, lp = parse_host_port(local)
            if lh in ("0.0.0.0", "::", "*"):
                key = (lh, lp, pname)
                if key not in seen_listen:
                    seen_listen.add(key)
                    listen_open.append({"address": lh, "port": lp, "process": pname, "pid": pid})
listen_open.sort(key=lambda x: x["port"])

# 2. Все процессы (/proc)
susp_procs = []
susp_proc_map = {}
remote_tools = []
my_pid = os.getpid()
for entry in os.listdir("/proc"):
    if not entry.isdigit():
        continue
    pid = int(entry)
    if pid == my_pid:
        continue
    pdir = f"/proc/{pid}"
    try:
        comm = open(f"{pdir}/comm", "r", encoding="utf-8", errors="ignore").read().strip()
    except Exception:
        continue
    try:
        exe = os.readlink(f"{pdir}/exe")
    except Exception:
        exe = ""
    try:
        cmd = open(f"{pdir}/cmdline", "rb").read().replace(b"\x00", b" ").decode("utf-8", errors="ignore").strip()
    except Exception:
        cmd = ""
    eps = sorted(est_by_pid.get(pid, set()))
    if remote_re.match(comm):
        remote_tools.append({"name": comm, "pid": pid, "path": exe, "remoteEndpoints": eps[:4]})
    reasons = []
    sev = "ok"
    if exe.endswith(" (deleted)") and not re.match(r"^(chrome|chromium|firefox|code|node|electron|steam)", comm, re.I):
        reasons.append("бинарник удалён с диска")
        sev = "danger"
    if exe and risky_dir_re.match(exe):
        reasons.append("запуск из /tmp, /dev/shm или /run/user")
        sev = "danger"
    elif exe and hidden_home_re.match(exe) and not benign_hidden_re.match(exe):
        reasons.append("запуск из скрытой папки в $HOME")
        if sev != "danger":
            sev = "warning"
    if cmd and susp_cmd_re.search(cmd) and "zond-linux.sh" not in cmd:
        reasons.append("подозрительная команда")
        sev = "danger"
    if reasons:
        r_str = "; ".join(reasons)
        skey = (comm, exe, r_str)
        existing = susp_proc_map.get(skey)
        if existing is None:
            item = {"name": comm, "pid": pid, "pids": [pid], "count": 1, "severity": sev, "path": exe, "reasons": r_str, "remoteEndpoints": eps[:6]}
            susp_proc_map[skey] = item
            susp_procs.append(item)
        else:
            existing["count"] += 1
            existing["pids"].append(pid)
            if sev == "danger":
                existing["severity"] = "danger"
            merged = []
            for e in existing["remoteEndpoints"] + eps:
                if e not in merged:
                    merged.append(e)
            existing["remoteEndpoints"] = merged[:6]

# Группировка внешних подключений
conn_groups = {}
for pname, pid, ep, is_bad in ext_conns:
    g = conn_groups.setdefault((pname, pid), {"name": pname, "pid": pid, "endpoints": set(), "suspicious": False})
    g["endpoints"].add(ep)
    if is_bad:
        g["suspicious"] = True
conn_list = []
for g in conn_groups.values():
    eps = sorted(g["endpoints"])
    conn_list.append({"name": g["name"], "pid": g["pid"], "endpoints": eps[:5], "totalEndpoints": len(eps), "suspicious": g["suspicious"]})
conn_list.sort(key=lambda x: (0 if x["suspicious"] else 1, -x["totalEndpoints"], x["name"]))

# 3. Закрепление (cron, systemd, autostart, rc, LD_PRELOAD, ssh)
persist = []
try:
    cron = subprocess.check_output(["crontab", "-l"], text=True, stderr=subprocess.DEVNULL)
    for ln in cron.splitlines():
        s = ln.strip()
        if s and not s.startswith("#") and re.search(r"(/tmp/|/dev/shm/|curl|wget|base64|\|\s*(ba|z)?sh|/dev/tcp/|nc\s+-e)", s, re.I):
            persist.append({"kind": "cron", "name": "user crontab", "detail": s[:180], "severity": "danger"})
except Exception:
    pass

for sdir in (os.path.join(home, ".config/systemd/user"), "/etc/systemd/system"):
    if not os.path.isdir(sdir):
        continue
    for fn in os.listdir(sdir):
        if not fn.endswith(".service"):
            continue
        fp = os.path.join(sdir, fn)
        try:
            txt = open(fp, "r", encoding="utf-8", errors="ignore").read()
            for ln in txt.splitlines():
                if ln.strip().startswith("ExecStart=") and re.search(r"(/tmp/|/dev/shm/|/var/tmp/|curl|wget|base64|/\.)", ln, re.I):
                    persist.append({"kind": "systemd", "name": fn, "detail": ln.strip()[:180], "severity": "warning"})
        except Exception:
            pass

autostart_dir = os.path.join(home, ".config/autostart")
if os.path.isdir(autostart_dir):
    for fn in os.listdir(autostart_dir):
        fp = os.path.join(autostart_dir, fn)
        if fn.endswith(".desktop") and os.path.isfile(fp):
            try:
                txt = open(fp, "r", encoding="utf-8", errors="ignore").read()
                ex = next((l.strip() for l in txt.splitlines() if l.startswith("Exec=")), "")
                sev = "warning" if re.search(r"(/tmp/|/dev/shm/|curl|wget|base64)", ex, re.I) else "info"
                persist.append({"kind": "autostart", "name": fn, "detail": ex[:160], "severity": sev})
            except Exception:
                pass

for rc in (".bashrc", ".profile", ".bash_profile", ".zshrc"):
    fp = os.path.join(home, rc)
    if os.path.isfile(fp):
        try:
            for idx, ln in enumerate(open(fp, "r", encoding="utf-8", errors="ignore"), 1):
                if re.search(r"(curl\s+.*\|\s*(ba|z)?sh|wget\s+.*\|\s*(ba|z)?sh|base64\s+-d|/dev/tcp/|\bnc\s+-e\b|/tmp/\S+)", ln, re.I):
                    persist.append({"kind": "shell-rc", "name": f"{rc}:{idx}", "detail": ln.strip()[:160], "severity": "danger"})
        except Exception:
            pass

sec_flags = []
if os.environ.get("LD_PRELOAD"):
    sec_flags.append(f"Установлена переменная LD_PRELOAD={os.environ['LD_PRELOAD']}")
if os.path.isfile("/etc/ld.so.preload"):
    try:
        lp = open("/etc/ld.so.preload", "r", encoding="utf-8", errors="ignore").read().strip()
        if lp:
            sec_flags.append(f"Непустой /etc/ld.so.preload: {lp[:120]}")
    except Exception:
        pass
auth_keys = os.path.join(home, ".ssh/authorized_keys")
if os.path.isfile(auth_keys):
    cnt = sum(1 for l in open(auth_keys, "r", encoding="utf-8", errors="ignore") if l.strip() and not l.strip().startswith("#"))
    if cnt > 0:
        persist.append({"kind": "ssh", "name": "authorized_keys", "detail": f"ключей доступа: {cnt}", "severity": "info"})

# 4. Скрытые и свежие исполняемые файлы в /tmp, /var/tmp, /dev/shm и $HOME
hidden_files = []
for tdir in ("/tmp", "/var/tmp", "/dev/shm"):
    if not os.path.isdir(tdir):
        continue
    for root, dirs, files in os.walk(tdir):
        depth = root[len(tdir):].count(os.sep)
        if depth >= 2:
            dirs[:] = []
        for fn in files:
            fp = os.path.join(root, fn)
            try:
                st = os.lstat(fp)
                if not stat.S_ISREG(st.st_mode):
                    continue
                is_exec = bool(st.st_mode & 0o111)
                is_suid = bool(st.st_mode & stat.S_ISUID)
                is_hid = fn.startswith(".")
                if is_suid or (is_exec and (is_hid or st.st_mtime >= cutoff)):
                    reason = "SUID-бинарник в tmp!" if is_suid else ("скрытый исполняемый" if is_hid else "исполняемый (<=14 дн.)")
                    hidden_files.append({"name": fn, "path": fp, "reason": reason, "modified": datetime.datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M"), "severity": "danger" if (is_suid or is_hid) else "warning"})
            except Exception:
                pass
hidden_files = hidden_files[:30]

# 6. Аудит расширений браузеров (политики, сторонние, опасные права)
EXT_HIGH_PERMS = {"cookies", "proxy", "webRequest", "webRequestBlocking", "debugger", "nativeMessaging", "clipboardRead"}
EXT_WARN_PERMS = {"declarativeNetRequest", "management", "history", "tabs"}
EXT_BROAD_RE = re.compile(r"^(<all_urls>|\*://\*/\*|http://\*/\*|https://\*/\*|\*://\*\.\*.*)$")
STORE_URL_RE = re.compile(r"(clients2\.google\.com/service/update2/crx|edge\.microsoft\.com/extensionwebstorebase|addons\.opera\.com|browser\.yandex)", re.I)

def resolve_ext_name(ext_dir, raw_name):
    if not raw_name:
        return ""
    m = re.match(r"^__MSG_(.+)__$", raw_name)
    if m:
        key = m.group(1).lower()
        for loc in ("ru", "en", "en_US", "en_GB"):
            lp = os.path.join(ext_dir, "_locales", loc, "messages.json")
            if os.path.isfile(lp):
                try:
                    data = json.load(open(lp, encoding="utf-8", errors="ignore"))
                    for k, v in data.items():
                        if k.lower() == key and isinstance(v, dict) and v.get("message"):
                            return str(v["message"])
                except Exception:
                    pass
    return raw_name

forced_ext_policies = []
forced_ext_ids = set()
for bname, pdir in (
    ("Chrome", "/etc/opt/chrome/policies/managed"),
    ("Chromium", "/etc/chromium/policies/managed"),
    ("Edge", "/etc/opt/edge/policies/managed"),
    ("Brave", "/etc/brave/policies/managed"),
):
    if os.path.isdir(pdir):
        for pf in glob.glob(os.path.join(pdir, "*.json")):
            try:
                pd = json.load(open(pf, encoding="utf-8", errors="ignore"))
                fl = pd.get("ExtensionInstallForcelist")
                if isinstance(fl, list):
                    for item in fl:
                        s = str(item)
                        eid = s.split(";", 1)[0].strip().lower()
                        if eid:
                            forced_ext_ids.add(eid)
                        forced_ext_policies.append({"browser": bname, "source": pf, "kind": "ExtensionInstallForcelist", "value": s})
                es = pd.get("ExtensionSettings")
                if isinstance(es, dict):
                    for eid, cfg in es.items():
                        if isinstance(cfg, dict) and cfg.get("installation_mode") == "force_installed":
                            forced_ext_ids.add(str(eid).lower())
                            forced_ext_policies.append({"browser": bname, "source": pf, "kind": "ExtensionSettings", "value": f"{eid} (force_installed)"})
            except Exception:
                pass

if os.path.isfile("/etc/firefox/policies/policies.json"):
    try:
        fd = json.load(open("/etc/firefox/policies/policies.json", encoding="utf-8", errors="ignore"))
        ext_cfg = (fd.get("policies") or {}).get("Extensions") or {}
        for item in (ext_cfg.get("Install") or []):
            forced_ext_policies.append({"browser": "Firefox", "source": "/etc/firefox/policies/policies.json", "kind": "Extensions.Install", "value": str(item)})
    except Exception:
        pass

browser_exts = []
ext_scanned = 0
for bname, broot in (
    ("Chrome", os.path.join(home, ".config/google-chrome")),
    ("Chromium", os.path.join(home, ".config/chromium")),
    ("Edge", os.path.join(home, ".config/microsoft-edge")),
    ("Brave", os.path.join(home, ".config/BraveSoftware/Brave-Browser")),
    ("Yandex", os.path.join(home, ".config/yandex-browser")),
):
    if not os.path.isdir(broot):
        continue
    for entry in os.listdir(broot):
        if entry != "Default" and not re.match(r"^Profile \d+$", entry):
            continue
        ext_root = os.path.join(broot, entry, "Extensions")
        if not os.path.isdir(ext_root):
            continue
        for ext_id in os.listdir(ext_root):
            ep = os.path.join(ext_root, ext_id)
            if not os.path.isdir(ep):
                continue
            vers = sorted(
                [v for v in os.listdir(ep) if os.path.isdir(os.path.join(ep, v))],
                key=lambda s: tuple(int(x) for x in re.findall(r"\d+", s)) or (0,),
                reverse=True,
            )
            if not vers:
                continue
            vdir = os.path.join(ep, vers[0])
            mp = os.path.join(vdir, "manifest.json")
            if not os.path.isfile(mp):
                continue
            ext_scanned += 1
            try:
                mf = json.load(open(mp, encoding="utf-8", errors="ignore"))
                name = resolve_ext_name(vdir, str(mf.get("name") or "")) or ext_id
                upd = str(mf.get("update_url") or "")
                non_store = (not upd) or (not STORE_URL_RE.search(upd))
                is_forced = ext_id.lower() in forced_ext_ids
                perms = [p for p in (mf.get("permissions") or []) if isinstance(p, str)] + [p for p in (mf.get("optional_permissions") or []) if isinstance(p, str)]
                hosts = [h for h in (mf.get("host_permissions") or []) if isinstance(h, str)] + [p for p in perms if EXT_BROAD_RE.match(p)]
                broad = any(EXT_BROAD_RE.match(h) for h in hosts)
                high = sorted({p for p in perms if p in EXT_HIGH_PERMS})
                warn = sorted({p for p in perms if p in EXT_WARN_PERMS})
                all_risky = high + warn
                reasons = []
                sev = "ok"
                if is_forced:
                    reasons.append("принудительная установка политикой")
                    sev = "danger"
                if non_store:
                    reasons.append("без update_url (стороннее/unpacked)" if not upd else "не из официального магазина")
                    if high:
                        sev = "danger"
                    elif all_risky and sev != "danger":
                        sev = "warning"
                if "debugger" in high and broad:
                    reasons.append("debugger + доступ ко всем сайтам")
                    sev = "danger"
                elif high and broad:
                    reasons.append("опасные права + доступ ко всем сайтам")
                    if sev == "ok":
                        sev = "warning"
                elif len(all_risky) >= 3:
                    reasons.append(f"много чувствительных прав ({len(all_risky)})")
                    if sev == "ok":
                        sev = "warning"
                if sev != "ok":
                    browser_exts.append({
                        "browser": bname,
                        "profile": entry,
                        "id": ext_id,
                        "name": name,
                        "version": str(mf.get("version") or ""),
                        "nonStore": non_store,
                        "forced": is_forced,
                        "broadHosts": broad,
                        "riskyPerms": all_risky,
                        "reasons": "; ".join(reasons),
                        "severity": sev,
                    })
            except Exception:
                pass

for ff_root in (os.path.join(home, ".mozilla/firefox"), os.path.join(home, "snap/firefox/common/.mozilla/firefox")):
    if not os.path.isdir(ff_root):
        continue
    for prof in os.listdir(ff_root):
        ej = os.path.join(ff_root, prof, "extensions.json")
        if not os.path.isfile(ej):
            continue
        try:
            data = json.load(open(ej, encoding="utf-8", errors="ignore"))
            for ad in (data.get("addons") or []):
                loc = str(ad.get("location") or "")
                if loc in ("app-builtin", "app-system-defaults", "app-system-addons"):
                    continue
                if ad.get("type") != "extension":
                    continue
                ext_scanned += 1
                ad_name = str((ad.get("defaultLocale") or {}).get("name") or ad.get("id") or "")
                signed = ad.get("signedState")
                is_unsigned = signed in (0, -1)
                up = ad.get("userPermissions") or {}
                perms = [p for p in (up.get("permissions") or []) if isinstance(p, str)]
                origins = [o for o in (up.get("origins") or []) if isinstance(o, str)]
                broad = any(EXT_BROAD_RE.match(o) for o in origins)
                high = sorted({p for p in perms if p in EXT_HIGH_PERMS})
                warn = sorted({p for p in perms if p in EXT_WARN_PERMS})
                all_risky = high + warn
                reasons = []
                sev = "ok"
                if is_unsigned:
                    reasons.append("неподписанное/sideload")
                    sev = "danger"
                if loc not in ("app-profile", "app-global"):
                    reasons.append(f"нестандартный источник ({loc})")
                    if sev == "ok":
                        sev = "warning"
                if high and broad:
                    reasons.append("опасные права + доступ ко всем сайтам")
                    if sev == "ok":
                        sev = "warning"
                if sev != "ok":
                    browser_exts.append({
                        "browser": "Firefox",
                        "profile": prof,
                        "id": str(ad.get("id") or ""),
                        "name": ad_name,
                        "version": str(ad.get("version") or ""),
                        "nonStore": is_unsigned,
                        "forced": False,
                        "broadHosts": broad,
                        "riskyPerms": all_risky,
                        "reasons": "; ".join(reasons),
                        "severity": sev,
                    })
        except Exception:
            pass

browser_exts.sort(key=lambda x: (0 if x["severity"] == "danger" else 1, x["browser"], x["name"]))

# === ВЫВОД ===
print("")
print("================ ГЛУБОКАЯ ПРОВЕРКА СИСТЕМЫ ================")
print("  Уровни: [!] критично   [~] предупреждение   [i] информация (не обязательно угроза)")
print("")
print(f"[1. Подозрительные процессы ({len(susp_procs)})]")
if not susp_procs:
    print("  [ok] Явно подозрительных процессов не найдено.")
else:
    for p in sorted(susp_procs, key=lambda x: 0 if x["severity"] == "danger" else 1)[:20]:
        tag = "[!]" if p["severity"] == "danger" else "[~]"
        ep = f" -> {', '.join(p['remoteEndpoints'])}" if p["remoteEndpoints"] else ""
        cnt = p.get("count", 1)
        label = f"{p['name']} (x{cnt})" if cnt > 1 else p["name"]
        pid_txt = f"{p['pid']} (+{cnt - 1})" if cnt > 1 else str(p["pid"])
        print(f"  {tag} {label:<22} PID:{pid_txt:<10} {p['reasons']}{ep}")
        if p["path"]:
            print(f"      {p['path']}")

print("")
print(f"[2. Внешние подключения (ESTABLISHED: {len(conn_list)} проц.) и удалённый доступ]")
if remote_tools:
    for rt in remote_tools:
        ep = f" -> {', '.join(rt['remoteEndpoints'])}" if rt["remoteEndpoints"] else ""
        print(f"  [~] Удалённый доступ/туннель: {rt['name']} (PID {rt['pid']}){ep}")
    print("      Пояснение: если ставил эту программу сам (AnyDesk/RustDesk/ssh и т. п.) — это норма.")
else:
    print("  [ok] Активных программ удалённого доступа не найдено.")
for c in conn_list[:15]:
    tag = "[!]" if c["suspicious"] else " * "
    more = f" (+{c['totalEndpoints'] - 5})" if c["totalEndpoints"] > 5 else ""
    print(f"  {tag} {c['name']:<20} -> {', '.join(c['endpoints'])}{more}")
if listen_open:
    print("  Открытые в сеть LISTEN-порты (0.0.0.0 / ::):")
    for lo in listen_open[:12]:
        print(f"    :{lo['port']:<6} {lo['process']:<20} ({lo['address']})")

print("")
print(f"[3. Автозагрузка, cron, systemd и shell-rc ({len(persist)})]")
if not persist:
    print("  [ok] Подозрительных точек закрепления не найдено.")
else:
    for pf in sorted(persist, key=lambda x: {"danger": 0, "warning": 1}.get(x["severity"], 2))[:20]:
        tag = "[!]" if pf["severity"] == "danger" else ("[+]" if pf["severity"] == "info" else "[~]")
        print(f"  {tag} [{pf['kind']:<9}] {pf['name']}")
        print(f"      {pf['detail']}")

print("")
print(f"[4. Скрытые и свежие исполняемые файлы (/tmp, /var/tmp, /dev/shm): {len(hidden_files)}]")
if not hidden_files:
    print("  [ok] Подозрительных исполняемых файлов во временных папках не найдено.")
else:
    for hf in hidden_files[:18]:
        tag = "[!]" if hf["severity"] == "danger" else "[~]"
        print(f"  {tag} {hf['name']:<28} {hf['reason']} ({hf['modified']})")
        print(f"      {hf['path']}")
    print("      Пояснение: свежий файл сам по себе не вредонос — проверь папку и источник скачивания.")

print("")
print("[5. Подмена загрузчика / анти-анализ]")
if not sec_flags:
    print("  [ok] LD_PRELOAD и /etc/ld.so.preload чисты.")
else:
    for sf in sec_flags:
        print(f"  [!] {sf}")
print("  Примечание: умный вредонос может прятаться по имени zond или на уровне ядра (LKM-руткит).")
print("  При подозрении на руткит проверяй систему с Live USB.")

print("")
print(f"[6. Расширения браузеров (проверено: {ext_scanned}, флагов: {len(browser_exts)}, политик: {len(forced_ext_policies)})]")
if forced_ext_policies:
    for fp in forced_ext_policies:
        print(f"  [!] [Политика {fp['browser']}] {fp['kind']}: {fp['value']} ({fp['source']})")
if not browser_exts and not forced_ext_policies:
    print("  [ok] Принудительных политик и подозрительных расширений не найдено.")
else:
    for be in browser_exts[:20]:
        tag = "[!]" if be["severity"] == "danger" else "[~]"
        perms_str = f" | права: {', '.join(be['riskyPerms'])}" if be["riskyPerms"] else ""
        print(f"  {tag} [{be['browser']}/{be['profile']}] {be['name']} ({be['version']})")
        print(f"      {be['reasons']}{perms_str}")
    print("      Пояснение: VPN, блокировщикам рекламы и менеджерам паролей чувствительные права тоже бывают нужны.")

report = {
    "schemaVersion": "1.1",
    "type": "deep-audit",
    "platform": "linux",
    "createdAt": datetime.datetime.now(datetime.timezone.utc).astimezone().isoformat(),
    "suspiciousProcesses": susp_procs,
    "remoteAccessTools": remote_tools,
    "externalConnections": conn_list,
    "openListenPorts": listen_open,
    "persistenceFindings": persist,
    "hiddenOrFreshFiles": hidden_files,
    "securityFlags": sec_flags,
    "forcedExtensionPolicies": forced_ext_policies,
    "browserExtensions": browser_exts,
    "browserExtensionsScanned": ext_scanned,
}
with open(out_file, "w", encoding="utf-8") as f:
    json.dump(report, f, ensure_ascii=False, indent=2)
print("")
print(f"[zond] Отчёт глубокой проверки сохранён: {out_file}")

def hide_user_path(text):
    import socket as _sock
    if not text:
        return ""
    res = str(text)
    if home:
        res = res.replace(home, "<USER_HOME>")
    user = os.environ.get("USER") or ""
    if user:
        res = res.replace(f"/{user}/", "/<USER>/")
        if len(user) >= 3:
            res = re.sub(r"\b" + re.escape(user) + r"\b", "<USER>", res)
    try:
        hn = _sock.gethostname()
        if hn and len(hn) >= 3:
            res = re.sub(r"\b" + re.escape(hn) + r"\b", "<HOST>", res)
    except Exception:
        pass
    return res

md_file = os.path.join(os.path.dirname(out_file), "zond-summary.md")
md_lines = [
    "# zond — сводка глубокой проверки (Linux)",
    "",
    f"- Дата: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M')}",
    f"- Подозрительные процессы (группы): {len(susp_procs)}",
    f"- Удалённый доступ: {len(remote_tools)}",
    f"- Автозагрузка / закрепление: {len(persist)}",
    f"- Скрытые и свежие файлы: {len(hidden_files)}",
    f"- Флаги защиты: {len(sec_flags)}",
    f"- Расширения браузеров: проверено {ext_scanned}, флагов {len(browser_exts)}, принудительных политик {len(forced_ext_policies)}",
    "",
]
if susp_procs:
    md_lines.append("## Процессы")
    for p in susp_procs[:10]:
        cnt_str = f" (x{p['count']})" if p.get("count", 1) > 1 else ""
        md_lines.append(f"- [{p['severity']}] `{p['name']}{cnt_str}` — {p['reasons']} (`{hide_user_path(p['path'])}`)")
    md_lines.append("")
if sec_flags:
    md_lines.append("## Защита")
    for sf in sec_flags:
        md_lines.append(f"- [danger] {hide_user_path(sf)}")
    md_lines.append("")
if forced_ext_policies or browser_exts:
    md_lines.append("## Расширения браузеров")
    for fp in forced_ext_policies:
        md_lines.append(f"- [danger] политика `{fp['browser']}` `{fp['kind']}`")
    for be in browser_exts[:10]:
        md_lines.append(f"- [{be['severity']}] `{be['browser']}` {be['name']} — {be['reasons']}")
    md_lines.append("")
with open(md_file, "w", encoding="utf-8") as f:
    f.write("\n".join(md_lines) + "\n")
print(f"[zond] Анонимизированная сводка для Issues: {md_file}")
PYEOF
  if [ ! -f "${BACKUP_DIR}/baseline.json" ]; then
    echo "[zond] Снимок сети ещё не создан — сохраняю автоматически..."
    zond_baseline
  fi
  zond_long_stream 180 || true
}

zond_long_stream() {
  local dur="${1:-180}"
  if ! command -v python3 >/dev/null 2>&1; then
    echo "[zond] Для теста долгого удержания нужен python3."
    return 1
  fi
  python3 - "${dur}" <<'PYEOF'
import socket, ssl, sys, time
dur = max(30, int(sys.argv[1])) if len(sys.argv) > 1 and sys.argv[1].isdigit() else 180
print("")
print(f"[zond] Тест долгого удержания TLS/HTTPS-соединения ({dur} сек)...")
print("  Цель: github.com:443 (keep-alive + проверка каждые 20 сек на RST/таймаут)")
start = time.time()
drops = 0
checks = 0
ctx = ssl.create_default_context()
sock = None
ssock = None
try:
    sock = socket.create_connection(("github.com", 443), timeout=8.0)
    sock.settimeout(8.0)
    ssock = ctx.wrap_socket(sock, server_hostname="github.com")
    req = b"HEAD /robots.txt HTTP/1.1\r\nHost: github.com\r\nConnection: keep-alive\r\nUser-Agent: zond/1.3\r\n\r\n"
    while time.time() - start < dur:
        checks += 1
        try:
            ssock.sendall(req)
            data = ssock.recv(4096)
            if not data:
                drops += 1
                print(f"  [!] {int(time.time()-start):>4}s — сервер/сеть закрыла keep-alive соединение (EOF/RST)")
                break
            print(f"  [ok] {int(time.time()-start):>4}s / {dur}s — соединение живо (ответ {len(data)} Б)")
        except Exception as e:
            drops += 1
            print(f"  [!] {int(time.time()-start):>4}s — обрыв соединения: {e}")
            break
        rem = dur - int(time.time() - start)
        if rem <= 0:
            break
        time.sleep(min(20, rem))
except Exception as e:
    drops += 1
    print(f"  [!] Не удалось установить долгое TLS-соединение: {e}")
finally:
    try:
        if ssock: ssock.close()
    except Exception: pass
    try:
        if sock: sock.close()
    except Exception: pass
print("")
if drops == 0:
    print(f"[zond] Итог: обрывов за {dur} сек не зафиксировано ({checks} проверок).")
else:
    print(f"[zond] Итог: зафиксирован обрыв/сброс соединения (проверок до сбоя: {checks}).")
PYEOF
}

zond_fix() {
  echo ""
  echo "[zond] Поиск и исправление найденных проблем (Linux)..."
  local found=0
  local fixed=0

  # 1. Прокси GNOME
  if command -v gsettings >/dev/null 2>&1; then
    local gmode
    gmode="$(gsettings get org.gnome.system.proxy mode 2>/dev/null | tr -d "'")"
    if [ -n "${gmode}" ] && [ "${gmode}" != "none" ]; then
      found=$((found + 1))
      echo ""
      echo "  [1] Активен системный прокси GNOME: mode=${gmode}"
      read -r -p "      Сбросить системный прокси на 'none'? (y/N): " ans
      case "${ans}" in
        y|Y|д|Д)
          gsettings set org.gnome.system.proxy mode 'none' 2>/dev/null || true
          fixed=$((fixed + 1))
          echo "      [ok] Прокси GNOME сброшен."
          ;;
      esac
    fi
  fi

  # 2. Зависшие службы zapret / nfqws / tpws и таблица nftables
  local active_svc=""
  for svc in zapret nfqws tpws; do
    if systemctl is-active --quiet "${svc}" 2>/dev/null; then
      active_svc="${active_svc} ${svc}"
    fi
  done
  local has_nft=0
  if command -v nft >/dev/null 2>&1; then
    if nft list table inet zapret >/dev/null 2>&1 || sudo -n nft list table inet zapret >/dev/null 2>&1; then
      has_nft=1
    fi
  fi
  if [ -n "${active_svc}" ] || [ "${has_nft}" -eq 1 ]; then
    found=$((found + 1))
    echo ""
    echo "  [2] Активны службы/таблицы обхода DPI:${active_svc} (nftables zapret=${has_nft})"
    read -r -p "      Остановить их и удалить таблицу inet zapret? (y/N): " ans
    case "${ans}" in
      y|Y|д|Д)
        sudo systemctl stop zapret nfqws tpws 2>/dev/null || true
        sudo nft delete table inet zapret 2>/dev/null || true
        fixed=$((fixed + 1))
        echo "      [ok] Службы и правила nftables остановлены."
        ;;
    esac
  fi

  # 3. Подмены в /etc/hosts
  if [ -f /etc/hosts ]; then
    local bad_hosts
    bad_hosts="$(grep -nEi "^[[:space:]]*[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+[[:space:]].*\\b${ZOND_BAD_HOSTS_RE}\\b" /etc/hosts 2>/dev/null || true)"
    if [ -n "${bad_hosts}" ]; then
      found=$((found + 1))
      echo ""
      echo "  [3] В /etc/hosts найдены подозрительные подмены доменов:"
      echo "${bad_hosts}" | sed 's/^/      /'
      read -r -p "      Удалить эти строки из /etc/hosts? (y/N): " ans
      case "${ans}" in
        y|Y|д|Д)
          sudo sed -i -E "/^[[:space:]]*[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+[[:space:]].*\\b${ZOND_BAD_HOSTS_RE}\\b/Id" /etc/hosts
          sudo resolvectl flush-caches 2>/dev/null || sudo systemd-resolve --flush-caches 2>/dev/null || true
          fixed=$((fixed + 1))
          echo "      [ok] Строки удалены, кэш DNS сброшен."
          ;;
      esac
    fi
  fi

  # 4. Сторонние Root CA в /usr/local/share/ca-certificates/
  if [ -d /usr/local/share/ca-certificates ]; then
    local extra_ca
    extra_ca="$(find /usr/local/share/ca-certificates -type f 2>/dev/null || true)"
    if [ -n "${extra_ca}" ]; then
      found=$((found + 1))
      echo ""
      echo "  [4] Найдены сторонние сертификаты в /usr/local/share/ca-certificates/:"
      echo "${extra_ca}" | sed 's/^/      /'
      read -r -p "      Удалить их и обновить хранилище (update-ca-certificates)? (y/N): " ans
      case "${ans}" in
        y|Y|д|Д)
          while IFS= read -r ca_f; do
            [ -n "${ca_f}" ] && sudo rm -f "${ca_f}"
          done <<< "${extra_ca}"
          sudo update-ca-certificates --fresh 2>/dev/null || sudo update-ca-certificates 2>/dev/null || true
          fixed=$((fixed + 1))
          echo "      [ok] Сторонние сертификаты удалены."
          ;;
      esac
    fi
  fi

  if [ -f "${BACKUP_DIR}/hosts" ] && ! cmp -s "${BACKUP_DIR}/hosts" /etc/hosts 2>/dev/null; then
    found=$((found + 1))
    echo ""
    echo "  [5] Файл /etc/hosts отличается от сохранённого снимка."
    read -r -p "      Восстановить /etc/hosts из снимка? (y/N): " ans
    case "${ans}" in
      y|Y|д|Д)
        sudo cp "${BACKUP_DIR}/hosts" /etc/hosts
        sudo resolvectl flush-caches 2>/dev/null || sudo systemd-resolve --flush-caches 2>/dev/null || true
        fixed=$((fixed + 1))
        echo "      [ok] /etc/hosts восстановлен из снимка."
        ;;
    esac
  fi

  echo ""
  if [ "${found}" -eq 0 ]; then
    echo "[zond] Критических проблем для автоисправления не найдено."
  else
    echo "[zond] Найдено проблемных категорий: ${found}, исправлено: ${fixed}."
  fi
}

zond_kernel_check() {
  local out_dir out_file md_file
  out_dir="$(zond_out_dir)"
  out_file="${out_dir}/zond-kernel-report.json"
  md_file="${out_dir}/zond-kernel-summary.md"
  echo ""
  echo "[zond] Проверка целостности ядра и модулей (user mode, без своего модуля)..."
  if [ "$(id -u)" -ne 0 ]; then
    echo "  Совет: без sudo часть параметров Secure Boot / modinfo может быть недоступна."
  fi
  if ! command -v python3 >/dev/null 2>&1; then
    echo "  [!] python3 не найден — установи python3 для проверки ядра."
    return 1
  fi
  Z_OUT="${out_file}" Z_MD="${md_file}" python3 - <<'PYEOF'
import datetime, glob, json, os, re, subprocess

out_file = os.environ["Z_OUT"]
md_file = os.environ["Z_MD"]

# 1. Secure Boot (EFI vars)
sb_state = "unknown"
sb_detail = "н/д (нет efivars или Legacy BIOS)"
sb_files = glob.glob("/sys/firmware/efi/efivars/SecureBoot-*")
if sb_files:
    try:
        raw = open(sb_files[0], "rb").read()
        if len(raw) >= 5:
            val = raw[-1]
            sb_state = "enabled" if val == 1 else "disabled"
            sb_detail = "включён (UEFI)" if val == 1 else "выключен (UEFI)"
    except Exception:
        sb_detail = "ошибка чтения efivars (нужен sudo)"

# 2. Kernel lockdown
lockdown_state = "unknown"
lockdown_path = "/sys/kernel/security/lockdown"
if os.path.isfile(lockdown_path):
    try:
        txt = open(lockdown_path, encoding="utf-8", errors="ignore").read().strip()
        m = re.search(r"\[([^\]]+)\]", txt)
        lockdown_state = m.group(1) if m else txt
    except Exception:
        pass

# 3. Sysctl hardening
def read_sysctl(path):
    try:
        return open(path, encoding="utf-8", errors="ignore").read().strip()
    except Exception:
        return None

kptr = read_sysctl("/proc/sys/kernel/kptr_restrict")
dmesg_r = read_sysctl("/proc/sys/kernel/dmesg_restrict")
ubpf = read_sysctl("/proc/sys/kernel/unprivileged_bpf_disabled")

# 4. Kernel taint
TAINT_MAP = {
    0: ("P", "проприетарный модуль (например, nvidia)"),
    1: ("F", "принудительная загрузка модуля (force)"),
    6: ("B", "bad page"),
    12: ("O", "out-of-tree модуль (не из ядра)"),
    13: ("E", "неподписанный модуль (unsigned)"),
    15: ("K", "применён livepatch"),
    17: ("T", "используется staging-драйвер"),
}
taint_val = None
taint_flags = []
try:
    taint_val = int(open("/proc/sys/kernel/tainted", encoding="utf-8").read().strip())
    for bit, (code, desc) in TAINT_MAP.items():
        if taint_val & (1 << bit):
            taint_flags.append({"code": code, "bit": bit, "description": desc})
except Exception:
    pass

# 5. Загруженные модули (/proc/modules) и сверка с /sys/module
proc_mods = {}
if os.path.isfile("/proc/modules"):
    try:
        for line in open("/proc/modules", encoding="utf-8", errors="ignore"):
            parts = line.split()
            if parts:
                proc_mods[parts[0]] = parts[1:]
    except Exception:
        pass

sys_mods_live = set()
module_findings = []
if os.path.isdir("/sys/module"):
    for mname in os.listdir("/sys/module"):
        mdir = os.path.join("/sys/module", mname)
        istate = read_sysctl(os.path.join(mdir, "initstate"))
        if istate == "live":
            sys_mods_live.add(mname)
        mtaint = read_sysctl(os.path.join(mdir, "taint")) or ""
        if any(c in mtaint for c in ("E", "F", "O", "P")):
            reasons = []
            sev = "info"
            if "F" in mtaint:
                reasons.append("принудительно загружен (F)")
                sev = "danger"
            if "E" in mtaint:
                reasons.append("неподписанный модуль (E)")
                if sev != "danger":
                    sev = "warning"
            if "O" in mtaint:
                reasons.append("out-of-tree модуль (O)")
                if sev != "danger":
                    sev = "warning"
            if "P" in mtaint:
                reasons.append("проприетарный модуль (P)")
            module_findings.append({"name": mname, "taint": mtaint, "severity": sev, "reasons": "; ".join(reasons)})

mismatches = []
if proc_mods and sys_mods_live:
    only_proc = sorted(set(proc_mods.keys()) - sys_mods_live)
    only_sys = sorted(sys_mods_live - set(proc_mods.keys()))
    for name in only_proc[:10]:
        mismatches.append({"source": "proc-only", "name": name, "severity": "warning", "detail": "Есть в /proc/modules, но отсутствует среди live в /sys/module"})
    for name in only_sys[:10]:
        mismatches.append({"source": "sys-only", "name": name, "severity": "warning", "detail": "Есть live в /sys/module, но отсутствует в /proc/modules"})

# 5b. Сверка с lsmod (если есть)
lsmod_mismatches = []
if proc_mods:
    try:
        r = subprocess.run(["lsmod"], capture_output=True, text=True, timeout=5)
        if r.returncode == 0:
            ls_mods = {ln.split()[0] for ln in r.stdout.splitlines()[1:] if ln.strip()}
            for name in sorted(ls_mods - set(proc_mods.keys()))[:10]:
                lsmod_mismatches.append({"source": "lsmod-only", "name": name, "severity": "warning", "detail": "Есть в lsmod, но отсутствует в /proc/modules"})
            for name in sorted(set(proc_mods.keys()) - ls_mods)[:10]:
                lsmod_mismatches.append({"source": "proc-only", "name": name, "severity": "warning", "detail": "Есть в /proc/modules, но отсутствует в lsmod"})
    except Exception:
        pass

# 5c. Кросс-проверка PID (поиск скрытых процессов: /proc vs ps)
hidden_pid_mismatches = []
ps_status = "unavailable"
if os.path.isdir("/proc"):
    import time
    def get_proc_pids():
        return {e for e in os.listdir("/proc") if e.isdigit()}
    def get_ps_pids():
        r = subprocess.run(["ps", "-eo", "pid="], capture_output=True, text=True, timeout=5)
        if r.returncode != 0:
            return None
        return {ln.strip() for ln in r.stdout.splitlines() if ln.strip().isdigit()}
    try:
        p1 = get_proc_pids()
        s1 = get_ps_pids()
        if s1 is not None:
            ps_status = "ok"
            diff_proc = (p1 - s1)
            diff_ps = (s1 - p1)
            if diff_proc or diff_ps:
                time.sleep(0.05)
                p2 = get_proc_pids()
                s2 = get_ps_pids()
                if s2 is not None:
                    for pid in sorted(diff_proc & (p2 - s2), key=lambda x: int(x))[:10]:
                        hidden_pid_mismatches.append({"source": "proc-only", "pid": int(pid), "severity": "warning", "detail": "PID есть в /proc, но не виден в ps"})
                    for pid in sorted(diff_ps & (s2 - p2), key=lambda x: int(x))[:10]:
                        hidden_pid_mismatches.append({"source": "ps-only", "pid": int(pid), "severity": "warning", "detail": "PID виден в ps, но отсутствует в /proc"})
    except Exception:
        pass

# 5d. Логи ядра (journalctl -k / dmesg)
klog_status = "unavailable"
klog_flags = []
klog_lines = []
try:
    r = subprocess.run(["journalctl", "-k", "--since", "7 days ago", "-n", "300", "--no-pager"], capture_output=True, text=True, timeout=6)
    if r.returncode == 0 and r.stdout.strip():
        klog_status = "journalctl"
        klog_lines = r.stdout.splitlines()
except Exception:
    pass
if not klog_lines:
    try:
        r = subprocess.run(["dmesg"], capture_output=True, text=True, timeout=5)
        if r.returncode == 0 and r.stdout.strip():
            klog_status = "dmesg"
            klog_lines = r.stdout.splitlines()[-300:]
    except Exception:
        pass
KLOG_PAT = re.compile(r"(module verification failed|loading of unsigned module|kernel tainted|lockdown:.*denied|taints kernel|rootkit|sys_call_table|kallsyms_lookup_name)", re.I)
seen_klog = set()
for ln in reversed(klog_lines):
    s = ln.strip()
    if s and KLOG_PAT.search(s):
        norm = s[-180:]
        if norm in seen_klog:
            continue
        seen_klog.add(norm)
        sev = "warning" if re.search(r"(verification failed|unsigned module|lockdown:.*denied|rootkit|sys_call_table)", s, re.I) else "info"
        klog_flags.append({"severity": sev, "line": norm})
        if len(klog_flags) >= 15:
            break

# 6. Подозрительные install-команды в /etc/modprobe.d
modprobe_flags = []
for cfg in glob.glob("/etc/modprobe.d/*.conf"):
    try:
        for ln_no, line in enumerate(open(cfg, encoding="utf-8", errors="ignore"), 1):
            s = line.strip()
            if s.startswith("install ") and re.search(r"(/tmp/|/dev/shm/|curl|wget|base64|\|\s*(ba|z)?sh)", s, re.I):
                modprobe_flags.append({"file": cfg, "line": ln_no, "severity": "danger", "detail": s[:160]})
    except Exception:
        pass

integrity_flags = []
if sb_state == "disabled":
    integrity_flags.append({"area": "SecureBoot", "severity": "warning", "detail": "Secure Boot выключен в UEFI"})
if lockdown_state == "none":
    integrity_flags.append({"area": "Lockdown", "severity": "info", "detail": "kernel lockdown в режиме none"})
if any(f["code"] == "F" for f in taint_flags):
    integrity_flags.append({"area": "Taint", "severity": "danger", "detail": "Загружен модуль с флагом force (F)"})

all_mismatches = mismatches + lsmod_mismatches
klog_warn = any(k["severity"] == "warning" for k in klog_flags)
has_danger = any(m["severity"] == "danger" for m in module_findings) or bool(modprobe_flags) or any(f["severity"] == "danger" for f in integrity_flags)
has_warn = bool(all_mismatches) or bool(hidden_pid_mismatches) or klog_warn or any(m["severity"] == "warning" for m in module_findings) or any(f["severity"] == "warning" for f in integrity_flags)
overall = "Есть критичные находки" if has_danger else ("Есть предупреждения" if has_warn else "Явных находок в user mode нет")

print("")
print("================ ЦЕЛОСТНОСТЬ ЯДРА И МОДУЛИ ================")
print("  Уровни: [!] критично   [~] предупреждение   [i] информация (user mode)")
print("")
print("[1. Состояние защиты ядра]")
print(f"  Secure Boot:               {sb_state} ({sb_detail})")
print(f"  Kernel lockdown:           {lockdown_state}")
taint_suffix = f" ({', '.join(f['code'] for f in taint_flags)})" if taint_flags else (" (clean)" if taint_val == 0 else "")
print(f"  kernel.tainted:            {taint_val if taint_val is not None else 'н/д'}{taint_suffix}")
print(f"  kptr_restrict / dmesg_r:   {kptr if kptr is not None else 'н/д'} / {dmesg_r if dmesg_r is not None else 'н/д'}")
print(f"  unprivileged_bpf_disabled: {ubpf if ubpf is not None else 'н/д'}")

print("")
print(f"[2. Загруженные модули (всего: {len(proc_mods)}, с флагами taint: {len(module_findings)})]")
if not module_findings:
    print("  [ok] Неподписанных/out-of-tree/принудительных модулей не найдено.")
else:
    module_findings.sort(key=lambda x: {"danger": 0, "warning": 1}.get(x["severity"], 2))
    for mf in module_findings[:20]:
        tag = "[!]" if mf["severity"] == "danger" else ("[i]" if mf["severity"] == "info" else "[~]")
        print(f"  {tag} {mf['name']:<22} [{mf['taint']}] {mf['reasons']}")
    print("      Пояснение: флаги P/O/E часто бывают у обычных драйверов NVIDIA, VirtualBox или WireGuard/DKMS.")

print("")
print(f"[3. Сверка /proc/modules vs /sys/module vs lsmod (расхождений: {len(all_mismatches)})]")
if not all_mismatches:
    print("  [ok] Расхождений между источниками модулей не найдено.")
else:
    for mm in all_mismatches:
        print(f"  [~] [{mm['source']}] {mm['name']} - {mm['detail']}")

print("")
print(f"[4. Сверка PID /proc vs ps (расхождений: {len(hidden_pid_mismatches)})]")
if ps_status != "ok":
    print("  [i] Утилита ps недоступна — сверка PID пропущена.")
elif not hidden_pid_mismatches:
    print("  [ok] Скрытых PID между /proc и ps не найдено.")
else:
    for hp in hidden_pid_mismatches:
        print(f"  [~] [{hp['source']}] PID {hp['pid']} - {hp['detail']}")

print("")
print(f"[5. Логи ядра ({klog_status}, совпадений: {len(klog_flags)})]")
if klog_status == "unavailable":
    print("  [i] Логи ядра (journalctl -k / dmesg) недоступны (возможно, нужен sudo).")
elif not klog_flags:
    print("  [ok] Ошибок подписи модулей или блокировок lockdown в логах не найдено.")
else:
    for kf in klog_flags[:10]:
        tag = "[~]" if kf["severity"] == "warning" else "[i]"
        print(f"  {tag} {kf['line']}")

if modprobe_flags:
    print("")
    print(f"[6. Подозрительные правила modprobe.d ({len(modprobe_flags)})]")
    for mp in modprobe_flags:
        print(f"  [!] {mp['file']}:{mp['line']} -> {mp['detail']}")

print("")
print(f"  Итог: {overall}")
print("  Важно: отсутствие находок в user mode НЕ доказывает отсутствие LKM-руткита.")

report = {
    "schemaVersion": "1.1",
    "type": "kernel-integrity",
    "platform": "linux",
    "createdAt": datetime.datetime.now(datetime.timezone.utc).astimezone().isoformat(),
    "overall": overall,
    "secureBoot": sb_state,
    "lockdown": lockdown_state,
    "tainted": taint_val,
    "taintFlags": taint_flags,
    "sysctl": {"kptr_restrict": kptr, "dmesg_restrict": dmesg_r, "unprivileged_bpf_disabled": ubpf},
    "integrityFlags": integrity_flags,
    "runningModulesCount": len(proc_mods),
    "moduleFindings": module_findings,
    "procSysMismatches": mismatches,
    "lsmodMismatches": lsmod_mismatches,
    "hiddenPidMismatches": hidden_pid_mismatches,
    "kernelLogStatus": klog_status,
    "kernelLogFlags": klog_flags,
    "modprobeFlags": modprobe_flags,
    "disclaimer": "User-mode check cannot prove absence of a kernel rootkit.",
}
with open(out_file, "w", encoding="utf-8") as f:
    json.dump(report, f, ensure_ascii=False, indent=2)

kmd = [
    "# zond — целостность ядра (Linux)",
    "",
    f"- Дата: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M')}",
    f"- Итог: {overall}",
    f"- Secure Boot: {sb_state}",
    f"- Kernel lockdown: {lockdown_state}",
    f"- kernel.tainted: {taint_val if taint_val is not None else 'н/д'}",
    f"- Загруженных модулей: {len(proc_mods)} (с флагами: {len(module_findings)})",
    f"- Расхождений модулей (/proc vs /sys vs lsmod): {len(all_mismatches)}",
    f"- Расхождений PID (/proc vs ps): {len(hidden_pid_mismatches)}",
    f"- Совпадений в логах ядра ({klog_status}): {len(klog_flags)}",
    "",
]
if module_findings:
    kmd.append("## Модули с замечаниями")
    for mf in module_findings[:15]:
        kmd.append(f"- [{mf['severity']}] `{mf['name']}` [{mf['taint']}] — {mf['reasons']}")
    kmd.append("")
if hidden_pid_mismatches:
    kmd.append("## Расхождения PID")
    for hp in hidden_pid_mismatches:
        kmd.append(f"- [{hp['severity']}] [{hp['source']}] PID {hp['pid']} — {hp['detail']}")
    kmd.append("")
if klog_flags:
    import socket as _ksock
    _khome = os.environ.get("HOME", "")
    _kuser = os.environ.get("USER", "")
    try:
        _khost = _ksock.gethostname()
    except Exception:
        _khost = ""
    def _k_hide(txt):
        s = str(txt)
        if _khome:
            s = s.replace(_khome, "<USER_HOME>")
        if _kuser:
            s = s.replace(f"/{_kuser}/", "/<USER>/")
            if len(_kuser) >= 3:
                s = re.sub(r"\b" + re.escape(_kuser) + r"\b", "<USER>", s)
        if _khost and len(_khost) >= 3:
            s = re.sub(r"\b" + re.escape(_khost) + r"\b", "<HOST>", s)
        return s
    kmd.append("## Логи ядра")
    for kf in klog_flags[:10]:
        kmd.append(f"- [{kf['severity']}] {_k_hide(kf['line'])}")
    kmd.append("")
kmd.append("> Отсутствие находок в user mode не доказывает отсутствие LKM-руткита.")
with open(md_file, "w", encoding="utf-8") as f:
    f.write("\n".join(kmd) + "\n")

print("")
print(f"[zond] Отчёт целостности ядра сохранён: {out_file}")
print(f"[zond] Короткая сводка для Issues: {md_file}")
PYEOF
}

zond_offline_scan() {
  local target="${1:-}"
  if [ -z "${target}" ]; then
    read -r -p "Путь к примонтированному диску (например /mnt/target): " target
  fi
  if [ -z "${target}" ] || [ ! -d "${target}" ]; then
    echo "[zond] Папка не найдена: ${target}"
    return 1
  fi
  local real_t
  real_t="$(realpath "${target}" 2>/dev/null || echo "${target}")"
  if [ "${real_t}" = "/" ]; then
    echo "[zond] Для офлайн-проверки укажи точку монтирования другого диска с Live USB, а не /."
    return 1
  fi
  local out_dir out_file
  out_dir="$(zond_out_dir)"
  out_file="${out_dir}/zond-offline-report.json"
  Z_TARGET="${real_t}" Z_OUT="${out_file}" python3 - <<'PYEOF'
import datetime, glob, json, os, re, time

root = os.environ["Z_TARGET"]
out_file = os.environ["Z_OUT"]
cutoff = time.time() - 14 * 86400

os_kind = "unknown"
findings = []
recent_drivers = []

win_sys32 = os.path.join(root, "Windows", "System32")
win_drv = os.path.join(win_sys32, "drivers")
if os.path.isdir(win_sys32):
    os_kind = "windows"
    if os.path.isdir(win_drv):
        for fn in os.listdir(win_drv):
            if not fn.lower().endswith(".sys"):
                continue
            fp = os.path.join(win_drv, fn)
            try:
                st = os.stat(fp)
                if st.st_mtime >= cutoff:
                    recent_drivers.append({
                        "file": fn,
                        "modified": datetime.datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M"),
                        "size": st.st_size,
                    })
            except Exception:
                pass
    hosts = os.path.join(win_drv, "etc", "hosts")
    if os.path.isfile(hosts):
        try:
            custom = [ln.strip() for ln in open(hosts, encoding="utf-8", errors="ignore") if ln.strip() and not ln.strip().startswith("#") and "localhost" not in ln.lower()]
            if custom:
                findings.append({"area": "hosts", "severity": "info", "detail": f"Нестандартных записей в hosts: {len(custom)}"})
        except Exception:
            pass
    if not os.path.isfile(os.path.join(win_sys32, "config", "SYSTEM")):
        findings.append({"area": "registry", "severity": "warning", "detail": "Не найден файл реестра Windows/System32/config/SYSTEM"})
elif os.path.isdir(os.path.join(root, "etc")):
    os_kind = "linux"
    ld_preload = os.path.join(root, "etc", "ld.so.preload")
    if os.path.isfile(ld_preload):
        try:
            content = open(ld_preload, encoding="utf-8", errors="ignore").read().strip()
            if content:
                findings.append({"area": "ld.so.preload", "severity": "warning", "detail": content[:200]})
        except Exception:
            pass
    for cfg in glob.glob(os.path.join(root, "etc", "modprobe.d", "*.conf")):
        try:
            for ln_no, line in enumerate(open(cfg, encoding="utf-8", errors="ignore"), 1):
                s = line.strip()
                if s.startswith("install ") and re.search(r"(/tmp/|/dev/shm/|curl|wget|base64|\|\s*(ba|z)?sh)", s, re.I):
                    findings.append({"area": "modprobe.d", "severity": "danger", "detail": f"{os.path.basename(cfg)}:{ln_no} -> {s[:160]}"})
        except Exception:
            pass
    for mbase in (os.path.join(root, "lib", "modules"), os.path.join(root, "usr", "lib", "modules")):
        if not os.path.isdir(mbase):
            continue
        for dp, _, fns in os.walk(mbase):
            for fn in fns:
                if not re.search(r"\.ko(\.(xz|gz|zst))?$", fn):
                    continue
                fp = os.path.join(dp, fn)
                try:
                    st = os.stat(fp)
                    if st.st_mtime >= cutoff:
                        recent_drivers.append({
                            "file": os.path.relpath(fp, root),
                            "modified": datetime.datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M"),
                            "size": st.st_size,
                        })
                except Exception:
                    pass
    hosts = os.path.join(root, "etc", "hosts")
    if os.path.isfile(hosts):
        try:
            custom = [ln.strip() for ln in open(hosts, encoding="utf-8", errors="ignore") if ln.strip() and not ln.strip().startswith("#") and "localhost" not in ln.lower() and not ln.strip().startswith(("::", "ff02::", "127.0.1.1"))]
            if custom:
                findings.append({"area": "hosts", "severity": "info", "detail": f"Нестандартных записей в hosts: {len(custom)}"})
        except Exception:
            pass

recent_drivers.sort(key=lambda x: x["modified"], reverse=True)
recent_drivers = recent_drivers[:30]

print("")
print("================ ОФЛАЙН-ПРОВЕРКА ДИСКА (READ-ONLY) ================")
print(f"  Путь: {root}")
print(f"  Обнаруженная ОС: {os_kind}")
print(f"  Находок: {len(findings)}   Свежих драйверов/модулей (14 дней): {len(recent_drivers)}")
for f in findings:
    tag = "[!]" if f["severity"] == "danger" else ("[i]" if f["severity"] == "info" else "[~]")
    print(f"  {tag} [{f['area']}] {f['detail']}")
for rd in recent_drivers[:10]:
    print(f"  [i] {rd['modified']}  {rd['file']}")

report = {
    "schemaVersion": "1.0",
    "type": "offline-scan",
    "target": root,
    "detectedOs": os_kind,
    "createdAt": datetime.datetime.now(datetime.timezone.utc).astimezone().isoformat(),
    "findings": findings,
    "recentDrivers": recent_drivers,
}
with open(out_file, "w", encoding="utf-8") as f:
    json.dump(report, f, ensure_ascii=False, indent=2)
print("")
print(f"[zond] Офлайн-отчёт сохранён: {out_file}")
PYEOF
}

zond_check_deps() {
  local verbose="${1:-0}"
  if [ "${verbose}" != "1" ] && [ "${ZOND_DEPS_CHECKED:-0}" = "1" ]; then
    return 0
  fi
  ZOND_DEPS_CHECKED=1

  local pm=""
  if command -v apt-get >/dev/null 2>&1; then pm="apt"
  elif command -v dnf >/dev/null 2>&1; then pm="dnf"
  elif command -v pacman >/dev/null 2>&1; then pm="pacman"
  elif command -v zypper >/dev/null 2>&1; then pm="zypper"
  elif command -v apk >/dev/null 2>&1; then pm="apk"
  elif command -v brew >/dev/null 2>&1; then pm="brew"
  elif command -v winget.exe >/dev/null 2>&1; then pm="winget"
  fi

  local -a missing_cmds=()
  local -a missing_pkgs=()
  local cmd pkg
  for cmd in python3 curl openssl ip ss ps; do
    if command -v "${cmd}" >/dev/null 2>&1; then
      if [ "${cmd}" = "python3" ] && ! python3 --version >/dev/null 2>&1; then
        : # broken stub (e.g. Microsoft Store alias)
      else
        continue
      fi
    fi
    case "${cmd}:${pm}" in
      ip:brew|ss:brew|ps:brew) continue ;;
      python3:pacman) pkg="python" ;;
      python3:winget) pkg="Python.Python.3.12" ;;
      python3:*) pkg="python3" ;;
      ip:*|ss:*) pkg="iproute2" ;;
      ps:pacman|ps:dnf|ps:zypper) pkg="procps-ng" ;;
      ps:*) pkg="procps" ;;
      *) pkg="${cmd}" ;;
    esac
    missing_cmds+=("${cmd}")
    local seen=0 existing
    for existing in "${missing_pkgs[@]:-}"; do
      if [ "${existing}" = "${pkg}" ]; then
        seen=1
        break
      fi
    done
    [ "${seen}" -eq 0 ] && missing_pkgs+=("${pkg}")
  done

  if [ "${#missing_cmds[@]}" -eq 0 ]; then
    [ "${verbose}" = "1" ] && echo "[ok] Все нужные компоненты установлены (python3, curl, openssl, ip, ss, ps)."
    return 0
  fi

  local pkgs_str="${missing_pkgs[*]}"
  local list_str
  list_str="$(printf '%s, ' "${missing_pkgs[@]}")"
  list_str="${list_str%, }"

  echo ""
  echo "[zond] Не найдены компоненты: ${list_str}"
  if [ -z "${pm}" ]; then
    echo "  Установи вручную пакеты: ${pkgs_str}"
    return 0
  fi
  if [ "${ZOND_NONINTERACTIVE:-0}" = "1" ]; then
    echo "  Подсказка: можно установить командой для ${pm} (${list_str})."
    return 0
  fi
  local can_prompt=0
  if [ -t 0 ]; then
    can_prompt=1
  elif [ -r /dev/tty ]; then
    can_prompt=2
  fi
  if [ "${can_prompt}" -eq 0 ]; then
    echo "  Подсказка: можно установить командой для ${pm} (${list_str})."
    return 0
  fi

  local ans=""
  if [ "${can_prompt}" -eq 1 ]; then
    read -r -p "Установить недостающие компоненты (${list_str})? (y/N): " ans
  else
    read -r -p "Установить недостающие компоненты (${list_str})? (y/N): " ans < /dev/tty
  fi
  case "${ans}" in
    y|Y|д|Д)
      local sudo_cmd=""
      if [ "$(id -u 2>/dev/null || echo 1)" -ne 0 ] && [ "${pm}" != "brew" ] && [ "${pm}" != "winget" ] && command -v sudo >/dev/null 2>&1; then
        sudo_cmd="sudo"
      fi
      case "${pm}" in
        apt) ${sudo_cmd} apt-get update && ${sudo_cmd} apt-get install -y "${missing_pkgs[@]}" ;;
        dnf) ${sudo_cmd} dnf install -y "${missing_pkgs[@]}" ;;
        pacman) ${sudo_cmd} pacman -S --needed --noconfirm "${missing_pkgs[@]}" ;;
        zypper) ${sudo_cmd} zypper install -y "${missing_pkgs[@]}" ;;
        apk) ${sudo_cmd} apk add "${missing_pkgs[@]}" ;;
        brew) brew install "${missing_pkgs[@]}" ;;
        winget)
          local wp
          for wp in "${missing_pkgs[@]}"; do
            if [ "${wp}" = "Python.Python.3.12" ]; then
              winget.exe install -e --id "${wp}" --accept-source-agreements --accept-package-agreements
            else
              echo "  [i] ${wp}: на Windows ставится отдельно или через Linux/WSL."
            fi
          done
          ;;
      esac
      ;;
    *)
      echo "[zond] Пропущено — часть проверок будет ограничена."
      ;;
  esac
}

case "${1:-}" in
  --probe) zond_check_deps 0; zond_probe; exit 0 ;;
  --full) zond_check_deps 0; zond_probe; zond_deep_scan; exit $? ;;
  --save-baseline) zond_baseline; exit 0 ;;
  --scan) zond_check_deps 0; zond_scan "${2:-}"; exit $? ;;
  --rollback) zond_rollback; exit 0 ;;
  --deep) zond_check_deps 0; zond_deep_scan; exit $? ;;
  --kernel) zond_check_deps 0; zond_kernel_check; exit $? ;;
  --offline-scan) zond_offline_scan "${2:-}"; exit $? ;;
  --check-deps) zond_check_deps 1; exit $? ;;
  --long-stream) zond_long_stream "${2:-180}"; exit $? ;;
  --fix) zond_fix; exit 0 ;;
esac

zond_check_deps 0

while true; do
  m_base="нет"
  [ -f "${BACKUP_DIR}/baseline.json" ] && m_base="есть"
  m_proxy="OFF"
  if command -v gsettings >/dev/null 2>&1; then
    gm="$(gsettings get org.gnome.system.proxy mode 2>/dev/null | tr -d "'")"
    [ -n "${gm}" ] && [ "${gm}" != "none" ] && m_proxy="${gm}"
  fi

  echo ""
  echo "============================================================"
  echo "  zond v1.3"
  echo "  Снимок: [${m_base}]   Прокси: [${m_proxy}]"
  echo "============================================================"
  echo ""
  echo ":: ДИАГНОСТИКА"
  echo "  [1] Полная проверка сети и системы    [+ 3 мин тест]"
  echo "  [2] Сохранить снимок сети             [${m_base}]"
  echo ""
  echo ":: БЕЗОПАСНОСТЬ"
  echo "  [3] Проверить папку, файл или .zip"
  echo "  [4] Целостность ядра и модули"
  echo ""
  echo ":: ВОССТАНОВЛЕНИЕ"
  echo "  [5] Исправить ошибки и откатить сеть"
  echo ""
  echo ":: ОФЛАЙН"
  echo "  [6] Проверить примонтированный диск   [Live USB]"
  echo ""
  echo "  [0] Выход"
  echo "------------------------------------------------------------"
  read -r -p "Выбери действие [0-6]: " choice
  case "${choice}" in
    1) zond_probe; zond_deep_scan || true ;;
    2) zond_baseline ;;
    3)
      read -r -p "Путь до папки, файла или .zip: " scan_path
      zond_scan "${scan_path}" || true
      ;;
    4) zond_kernel_check || true ;;
    5) zond_fix || true ;;
    6) zond_offline_scan || true ;;
    0|q|Q) exit 0 ;;
    *) echo "Неверный выбор." ;;
  esac
done
