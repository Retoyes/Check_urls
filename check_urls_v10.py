import base64
import csv
import ipaddress
import os
import re
import shutil
import time
from collections import Counter
from datetime import datetime, timezone
from urllib.parse import quote, urlsplit, urlunsplit

import requests
from openpyxl import Workbook
from openpyxl.chart import BarChart, Reference
from openpyxl.chart.label import DataLabelList
from openpyxl.chart.shapes import GraphicalProperties
from openpyxl.drawing.line import LineProperties
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.worksheet.table import Table, TableStyleInfo


# ========================= НАСТРОЙКИ =========================
# Ключи берутся из переменных окружения, в коде их хранить не нужно.
#   Windows (PowerShell):  setx GSB_API_KEY "..."   и   setx VT_API_KEY "..."
#   (после setx нужно перезапустить окно / Notepad++)
GSB_API_KEY = os.environ.get("GSB_API_KEY", "")
VT_API_KEY = os.environ.get("VT_API_KEY", "")

INPUT_FILE = "urls.txt"
# Имя results_v7 оставлено намеренно: так подхватятся уже проверенные ссылки.
OUTPUT_FILE = "results_v7.csv"
DOMAIN_OUTPUT_FILE = "domains_v7.csv"
EXCEL_OUTPUT_FILE = "results_v7.xlsx"

# Режим проверки доменов (хостов) через VirusTotal:
#   "not_found" — только для ссылок, которые VirusTotal сам по себе не нашёл
#                 (статус NOT_FOUND). Экономит время и лимит запросов.
#   "all"       — для всех ссылок.
#   "off"       — не проверять домены.
# Каждый уникальный домен проверяется один раз, результат сохраняется в
# DOMAIN_OUTPUT_FILE и при повторных запусках не запрашивается заново.
DOMAIN_CHECK_MODE = "not_found"

# Минимальный интервал между ЛЮБЫМИ двумя запросами к VirusTotal (секунды).
# Бесплатный лимит VirusTotal обычно ограничен несколькими запросами в минуту.
VT_DELAY_SECONDS = 16

# Пауза между запросами Google Safe Browsing.
GSB_DELAY_SECONDS = 0.5

TIMEOUT_SECONDS = 20

# Повторы при лимите запросов VirusTotal (HTTP 429).
# Ожидание растёт с каждой попыткой (60, 120, 180 ... секунд, максимум 300)
# или берётся из заголовка Retry-After, если сервер его прислал.
VT_MAX_RETRIES = 5
VT_RETRY_WAIT_SECONDS = 60
VT_RETRY_WAIT_MAX = 300

# Повторы для Google Safe Browsing при временных ошибках (429 / 5xx).
GSB_MAX_RETRIES = 3

# Как часто (в количестве проверенных записей) обновлять Excel во время работы.
EXCEL_EVERY = 25

# Пороги для VirusTotal в статистике: ссылка считается «обнаруженной», если
# число движков со статусом malicious не меньше порога.
VT_THRESHOLDS = (1, 3, 5)

# ФОРМАТ urls.txt (метки необязательны, поля разделяются пробелами):
#   URL [метка] [источник] [дата YYYY-MM-DD]
# Метка: malicious (вредоносная) или benign (безопасная).
# Дата: когда ссылка попала в базу угроз, нужна для разбивки по возрасту.
# Примеры:
#   http://bad.example/login malicious URLhaus 2026-11-20
#   https://www.wikipedia.org/ benign Tranco
#   https://just-a-url.example/           (без метки: в статистику
#                                          эффективности не входит)
# =============================================================


VT_BASE = "https://www.virustotal.com/api/v3"

CSV_FIELDNAMES = [
    "URL",
    "Domain",
    "Checked_At_UTC",
    "Google_Status",
    "Google_Threat_Types",
    "Google_Platforms",
    "Google_Details",
    "VirusTotal_Status",
    "VT_Malicious",
    "VT_Suspicious",
    "VT_Harmless",
    "VT_Undetected",
    "VT_Timeout",
    "VT_Last_Analysis_UTC",
    "VT_Details"
]
URL_STATUS_COLS = (3, 7)

DOMAIN_FIELDNAMES = [
    "Domain",
    "Checked_At_UTC",
    "VT_Status",
    "VT_Malicious",
    "VT_Suspicious",
    "VT_Harmless",
    "VT_Undetected",
    "VT_Timeout",
    "VT_Last_Analysis_UTC",
    "VT_Details"
]
DOMAIN_STATUS_COLS = (2,)


def safe_text(text):
    """Обрезает текст ошибки и вырезает из него API-ключи."""
    text = str(text)
    for secret in (GSB_API_KEY, VT_API_KEY):
        if secret:
            text = text.replace(secret, "***")
    return text[:250]


def normalize_url(url):
    """Нормализует URL для удаления точных дублей, не меняя путь и query."""
    url = url.strip()
    if not url:
        return None

    if "://" not in url:
        url = "https://" + url

    try:
        parts = urlsplit(url)

        if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
            return None

        scheme = parts.scheme.lower()
        hostname = parts.hostname.lower()

        # Убираем стандартные порты.
        port = parts.port
        if port and not ((scheme == "http" and port == 80) or
                         (scheme == "https" and port == 443)):
            netloc = f"{hostname}:{port}"
        else:
            netloc = hostname

        # Фрагмент (#...) серверу обычно не отправляется.
        path = parts.path or "/"
        return urlunsplit((scheme, netloc, path, parts.query, ""))

    except ValueError:
        return None


LABEL_ALIASES = {
    "malicious": "malicious", "bad": "malicious", "phishing": "malicious",
    "m": "malicious", "1": "malicious",
    "benign": "benign", "good": "benign", "safe": "benign",
    "b": "benign", "0": "benign",
}
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def parse_line(line):
    """'URL [метка] [источник...] [YYYY-MM-DD]' -> (url, метаданные)."""
    parts = line.split()
    meta = {"label": "", "source": "", "date": None, "unknown_label": ""}
    rest = parts[1:]

    if rest and rest[0].lower() in LABEL_ALIASES:
        meta["label"] = LABEL_ALIASES[rest[0].lower()]
        rest = rest[1:]
    elif rest and not DATE_RE.match(rest[0]):
        # Второе поле не похоже на метку: скорее всего, опечатка.
        meta["unknown_label"] = rest[0]

    source_parts = []
    for token in rest:
        if meta["date"] is None and DATE_RE.match(token):
            try:
                meta["date"] = datetime.strptime(token, "%Y-%m-%d").date()
                continue
            except ValueError:
                pass
        source_parts.append(token)
    meta["source"] = " ".join(source_parts)

    return parts[0], meta


def load_urls(filename):
    """Читает URL (с необязательными метками), нормализует и удаляет дубликаты."""
    with open(filename, "r", encoding="utf-8-sig") as file:
        raw_lines = [line.strip() for line in file if line.strip()]

    unique_urls = []
    meta_by_url = {}
    seen = set()
    invalid_count = 0
    duplicate_count = 0

    for raw_line in raw_lines:
        raw_url, meta = parse_line(raw_line)
        normalized = normalize_url(raw_url)

        if normalized is None:
            invalid_count += 1
            continue

        if normalized in seen:
            duplicate_count += 1
            # Если у первой копии метки не было, а у дубля есть, берём её.
            if not meta_by_url[normalized]["label"] and meta["label"]:
                meta_by_url[normalized] = meta
            continue

        seen.add(normalized)
        unique_urls.append(normalized)
        meta_by_url[normalized] = meta

    return unique_urls, len(raw_lines), duplicate_count, invalid_count, meta_by_url


def unique_hosts(urls):
    """Уникальные хосты (домены) в порядке появления в списке ссылок."""
    hosts = []
    seen = set()
    for url in urls:
        host = urlsplit(url).hostname or ""
        if host and host not in seen:
            seen.add(host)
            hosts.append(host)
    return hosts


def wanted_domain_hosts(urls):
    """Какие домены нужно проверить с учётом режима DOMAIN_CHECK_MODE."""
    if DOMAIN_CHECK_MODE == "all":
        return unique_hosts(urls)
    if DOMAIN_CHECK_MODE != "not_found":
        return []

    # Только для ссылок, которые VirusTotal не нашёл (смотрим уже сохранённый CSV).
    not_found = set()
    try:
        with open(OUTPUT_FILE, "r", newline="", encoding="utf-8-sig") as file:
            for row in csv.DictReader(file, delimiter=";"):
                if row.get("VirusTotal_Status") == "NOT_FOUND":
                    not_found.add(row.get("URL", ""))
    except OSError:
        pass
    return unique_hosts([url for url in urls if url in not_found])


# ===================== ПРОДОЛЖЕНИЕ ПОСЛЕ ОСТАНОВКИ =====================
def load_complete_rows(path, fieldnames, status_cols):
    """
    Читает прежний CSV и возвращает {ключ: строка} только для завершённых проверок.
    Строки, где в колонках статуса стоит ERROR_*, не считаются завершёнными:
    такие записи будут проверены заново.
    Возвращает None, если файл есть, но его формат не подходит.
    """
    if not os.path.exists(path):
        return {}

    try:
        with open(path, "r", newline="", encoding="utf-8-sig") as file:
            reader = csv.reader(file, delimiter=";")
            header = next(reader, None)
            if header is None:
                return {}  # пустой файл
            if header != fieldnames:
                return None

            done = {}
            for row in reader:
                # Обрезанная при аварийной остановке строка пропускается.
                if len(row) != len(fieldnames):
                    continue
                if any(row[col].startswith("ERROR") for col in status_cols):
                    continue
                done[row[0]] = row
            return done
    except (OSError, csv.Error, UnicodeDecodeError):
        return None


def rewrite_csv_atomically(path, fieldnames, rows):
    """Пересобирает CSV через временный файл, чтобы не потерять данные при сбое."""
    tmp_path = path + ".tmp"
    with open(tmp_path, "w", newline="", encoding="utf-8-sig") as file:
        writer = csv.writer(file, delimiter=";")
        writer.writerow(fieldnames)
        writer.writerows(rows)
    os.replace(tmp_path, path)


def prepare_csv(path, fieldnames, status_cols, wanted_keys, keep_all=False):
    """
    Готовит CSV к дозаписи. Возвращает (сохранённые строки, ключи к проверке).
    keep_all=True сохраняет все завершённые строки файла, даже если их нет
    в wanted_keys (нужно для доменов при смене режима проверки).
    Перед пересборкой делает копию path + '.bak'.
    """
    done = load_complete_rows(path, fieldnames, status_cols)
    if done is None:
        print(f"Файл {path} имеет другой формат, начинаю с нуля "
              f"(копия сохранена как {path}.bak).")
        done = {}

    if keep_all:
        kept = list(done.values())
    else:
        kept = [done[key] for key in wanted_keys if key in done]
    pending = [key for key in wanted_keys if key not in done]

    if os.path.exists(path):
        shutil.copy2(path, path + ".bak")
    rewrite_csv_atomically(path, fieldnames, kept)
    return kept, pending


# ===================== GOOGLE SAFE BROWSING =====================
def gsb_result(status, threat_types="", platforms="", details=""):
    return {
        "status": status,
        "threat_types": threat_types,
        "platforms": platforms,
        "details": details,
    }


def check_google_safe_browsing(url, session):
    """Проверяет URL через Google Safe Browsing API v4."""
    endpoint = "https://safebrowsing.googleapis.com/v4/threatMatches:find"

    payload = {
        "client": {
            "clientId": "student-research",
            "clientVersion": "2.0"
        },
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE"
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}]
        }
    }

    try:
        response = None
        for attempt in range(1, GSB_MAX_RETRIES + 1):
            # Ключ передаётся через params, а не вшивается в строку URL.
            response = session.post(
                endpoint,
                params={"key": GSB_API_KEY},
                json=payload,
                timeout=TIMEOUT_SECONDS
            )
            if (response.status_code in (429, 500, 502, 503, 504)
                    and attempt < GSB_MAX_RETRIES):
                time.sleep(5 * attempt)
                continue
            break

        if response.status_code != 200:
            return gsb_result(
                f"ERROR_HTTP_{response.status_code}",
                details=safe_text(response.text)
            )

        data = response.json()

        # Ошибка API не должна превращаться в «чисто».
        if "error" in data:
            message = data["error"].get("message", "Unknown API error")
            return gsb_result("ERROR_API", details=safe_text(message))

        matches = data.get("matches", [])

        if not matches:
            return gsb_result("NO_MATCH")

        threat_types = sorted({
            match.get("threatType", "UNKNOWN") for match in matches
        })
        platforms = sorted({
            match.get("platformType", "UNKNOWN") for match in matches
        })

        return gsb_result(
            "DETECTED",
            threat_types=", ".join(threat_types),
            platforms=", ".join(platforms)
        )

    except requests.RequestException as error:
        return gsb_result("ERROR_REQUEST", details=safe_text(error))
    except ValueError as error:
        return gsb_result("ERROR_RESPONSE", details=safe_text(error))


# ===================== VIRUSTOTAL =====================
def vt_result(status, details="", **stats):
    result = {
        "status": status,
        "malicious": "",
        "suspicious": "",
        "harmless": "",
        "undetected": "",
        "timeout": "",
        "analysis_date": "",
        "details": details,
    }
    result.update(stats)
    return result


_last_vt_call = None


def vt_throttle():
    """Выдерживает минимальный интервал между любыми запросами к VirusTotal."""
    global _last_vt_call
    if _last_vt_call is not None:
        wait = VT_DELAY_SECONDS - (time.monotonic() - _last_vt_call)
        if wait > 0:
            time.sleep(wait)
    _last_vt_call = time.monotonic()


def vt_is_quota_error(response):
    """Суточная/месячная квота VirusTotal исчерпана (ждать минуту бесполезно)."""
    try:
        code = response.json().get("error", {}).get("code", "")
    except ValueError:
        return False
    return "Quota" in str(code)


def vt_retry_wait(response, attempt):
    """Сколько ждать перед повтором: Retry-After от сервера или нарастающая пауза."""
    header = response.headers.get("Retry-After", "")
    try:
        wait = int(header)
    except ValueError:
        wait = VT_RETRY_WAIT_SECONDS * attempt
    return max(1, min(wait, VT_RETRY_WAIT_MAX))


def vt_request(endpoint, session):
    """
    GET-запрос к VirusTotal с учётом интервала и повторами при 429.
    Возвращает (response, None) либо (None, готовый результат ERROR_QUOTA).
    """
    headers = {"x-apikey": VT_API_KEY}
    response = None

    for attempt in range(1, VT_MAX_RETRIES + 1):
        vt_throttle()
        response = session.get(
            endpoint,
            headers=headers,
            timeout=TIMEOUT_SECONDS
        )

        if response.status_code == 429:
            # Квота исчерпана: останавливаем проверку, а не жжём время.
            if vt_is_quota_error(response):
                return None, vt_result(
                    "ERROR_QUOTA",
                    details="Исчерпана квота VirusTotal"
                )

            if attempt < VT_MAX_RETRIES:
                wait = vt_retry_wait(response, attempt)
                print(
                    f"    VirusTotal: лимит запросов (429), жду {wait} с, "
                    f"попытка {attempt}/{VT_MAX_RETRIES}..."
                )
                time.sleep(wait)
                continue
        break

    return response, None


def vt_parse(attributes):
    """Разбирает last_analysis_stats из ответа VirusTotal (для URL и для домена)."""
    stats = attributes.get("last_analysis_stats", {})

    malicious = stats.get("malicious", 0)
    suspicious = stats.get("suspicious", 0)

    # Не называем результат именно фишингом:
    # VT может обнаруживать и другие виды угроз.
    status = "DETECTED" if (malicious > 0 or suspicious > 0) else "NO_DETECTION"

    analysis_timestamp = attributes.get("last_analysis_date")
    if analysis_timestamp:
        analysis_date = datetime.fromtimestamp(
            analysis_timestamp, tz=timezone.utc
        ).isoformat()
    else:
        analysis_date = ""

    return vt_result(
        status,
        malicious=malicious,
        suspicious=suspicious,
        harmless=stats.get("harmless", 0),
        undetected=stats.get("undetected", 0),
        timeout=stats.get("timeout", 0),
        analysis_date=analysis_date
    )


def vt_lookup(endpoint, session, not_found_text):
    """Общая часть проверки URL и домена в VirusTotal."""
    try:
        response, error = vt_request(endpoint, session)
        if error:
            return error

        if response.status_code == 404:
            return vt_result("NOT_FOUND", details=not_found_text)

        if response.status_code != 200:
            return vt_result(
                f"ERROR_HTTP_{response.status_code}",
                details=safe_text(response.text)
            )

        return vt_parse(response.json()["data"]["attributes"])

    except requests.RequestException as error:
        return vt_result("ERROR_REQUEST", details=safe_text(error))
    except (ValueError, KeyError, TypeError) as error:
        return vt_result("ERROR_RESPONSE", details=safe_text(error))


def check_virustotal(url, session):
    """Получает уже имеющийся анализ URL из VirusTotal API v3."""
    url_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii")
    url_id = url_id.rstrip("=")

    return vt_lookup(
        f"{VT_BASE}/urls/{url_id}",
        session,
        "URL отсутствует в текущей базе VirusTotal "
        "(это не означает, что он безопасен)"
    )


def vt_domain_endpoint(host):
    """Адрес API для хоста: /domains/ для имён и /ip_addresses/ для IP."""
    try:
        ascii_host = host.encode("idna").decode("ascii")
    except UnicodeError:
        ascii_host = host

    safe_host = quote(ascii_host, safe="")
    try:
        ipaddress.ip_address(ascii_host)
        return f"{VT_BASE}/ip_addresses/{safe_host}"
    except ValueError:
        return f"{VT_BASE}/domains/{safe_host}"


def check_virustotal_domain(host, session):
    """Получает репутацию домена (хоста) из VirusTotal API v3."""
    return vt_lookup(
        vt_domain_endpoint(host),
        session,
        "Домен отсутствует в базе VirusTotal "
        "(это не означает, что он безопасен)"
    )


# ===================== ЗАПИСЬ CSV =====================
def write_result(writer, url, gsb, vt):
    checked_at = datetime.now(timezone.utc).isoformat()

    writer.writerow([
        url,
        urlsplit(url).hostname or "",
        checked_at,
        gsb["status"],
        gsb["threat_types"],
        gsb["platforms"],
        gsb["details"],
        vt["status"],
        vt["malicious"],
        vt["suspicious"],
        vt["harmless"],
        vt["undetected"],
        vt["timeout"],
        vt["analysis_date"],
        vt["details"]
    ])


def write_domain_result(writer, host, vt):
    checked_at = datetime.now(timezone.utc).isoformat()

    writer.writerow([
        host,
        checked_at,
        vt["status"],
        vt["malicious"],
        vt["suspicious"],
        vt["harmless"],
        vt["undetected"],
        vt["timeout"],
        vt["analysis_date"],
        vt["details"]
    ])


def format_vt_date(iso_value):
    """Превращает ISO-дату из CSV в читаемый вид для Excel."""
    if not iso_value:
        return "—"
    try:
        return datetime.fromisoformat(iso_value).strftime("%d.%m.%Y %H:%M")
    except ValueError:
        return iso_value


# ===================== СТАТИСТИКА ЭФФЕКТИВНОСТИ =====================
LABEL_TITLES = {"malicious": "вредоносная", "benign": "безопасная"}

AGE_BUCKETS = [
    ("до 7 дней", 0, 7),
    ("8–30 дней", 8, 30),
    ("старше 30 дней", 31, None),
]


def ratio(numerator, denominator):
    return numerator / denominator if denominator else None


def row_predictions(row):
    """
    Что «сказал» каждый сервис по строке результатов.
    google: True/False/None (None — ошибка проверки, строка исключается);
    vt: число движков malicious (NOT_FOUND считается как 0) или None при ошибке.
    """
    google_status = row.get("Google_Status", "")
    if google_status == "DETECTED":
        google = True
    elif google_status == "NO_MATCH":
        google = False
    else:
        google = None

    vt_status = row.get("VirusTotal_Status", "")
    if vt_status in ("DETECTED", "NO_DETECTION"):
        try:
            vt = int(row.get("VT_Malicious") or 0)
        except ValueError:
            vt = 0
    elif vt_status == "NOT_FOUND":
        vt = 0
    else:
        vt = None

    return {"google": google, "vt": vt, "not_found": vt_status == "NOT_FOUND"}


def method_prediction(key, pred):
    """True/False — метод счёл ссылку угрозой или нет; None — данных нет."""
    if key == "google":
        return pred["google"]
    if key == "any":
        if pred["google"] is None or pred["vt"] is None:
            return None
        return pred["google"] or pred["vt"] >= 1
    # ("vt", порог)
    if pred["vt"] is None:
        return None
    return pred["vt"] >= key[1]


def checked_date(row):
    try:
        return datetime.fromisoformat(row.get("Checked_At_UTC", "")).date()
    except ValueError:
        return datetime.now(timezone.utc).date()


def compute_stats(rows, meta):
    """Считает метрики эффективности, согласованность сервисов и разбивку по возрасту."""
    methods = [("Google Safe Browsing", "google")]
    for threshold in VT_THRESHOLDS:
        methods.append((f"VirusTotal (malicious ≥ {threshold})", ("vt", threshold)))
    methods.append(("Google или VirusTotal (≥ 1)", "any"))

    conf = {
        title: {"tp": 0, "fp": 0, "tn": 0, "fn": 0, "excluded": 0}
        for title, _ in methods
    }
    positives = negatives = unlabeled = not_found_labeled = 0
    both = google_only = vt_only = neither = 0
    ages = [
        {"title": title, "low": low, "high": high, "n": 0,
         "g_total": 0, "g_hit": 0, "v_total": 0, "v_hit": 0}
        for title, low, high in AGE_BUCKETS
    ]

    for row in rows:
        pred = row_predictions(row)

        # Согласованность Google и VirusTotal (≥1) — по всем ссылкам.
        if pred["google"] is not None and pred["vt"] is not None:
            google_flag, vt_flag = pred["google"], pred["vt"] >= 1
            if google_flag and vt_flag:
                both += 1
            elif google_flag:
                google_only += 1
            elif vt_flag:
                vt_only += 1
            else:
                neither += 1

        info = meta.get(row.get("URL", ""), {})
        label = info.get("label", "")
        if label not in LABEL_TITLES:
            unlabeled += 1
            continue

        truth = label == "malicious"
        if truth:
            positives += 1
        else:
            negatives += 1
        if pred["not_found"]:
            not_found_labeled += 1

        for title, key in methods:
            flag = method_prediction(key, pred)
            cell = conf[title]
            if flag is None:
                cell["excluded"] += 1
            elif truth and flag:
                cell["tp"] += 1
            elif truth:
                cell["fn"] += 1
            elif flag:
                cell["fp"] += 1
            else:
                cell["tn"] += 1

        # Возраст ссылки на момент проверки (только вредоносные с датой).
        if truth and info.get("date"):
            age_days = max(0, (checked_date(row) - info["date"]).days)
            for bucket in ages:
                if age_days >= bucket["low"] and (
                        bucket["high"] is None or age_days <= bucket["high"]):
                    bucket["n"] += 1
                    if pred["google"] is not None:
                        bucket["g_total"] += 1
                        bucket["g_hit"] += 1 if pred["google"] else 0
                    if pred["vt"] is not None:
                        bucket["v_total"] += 1
                        bucket["v_hit"] += 1 if pred["vt"] >= 1 else 0
                    break

    method_stats = []
    for title, _ in methods:
        c = conf[title]
        method_stats.append({
            "title": title,
            **c,
            "tpr": ratio(c["tp"], c["tp"] + c["fn"]),
            "fpr": ratio(c["fp"], c["fp"] + c["tn"]),
            "precision": ratio(c["tp"], c["tp"] + c["fp"]),
            "accuracy": ratio(c["tp"] + c["tn"],
                              c["tp"] + c["fp"] + c["tn"] + c["fn"]),
        })

    total = both + google_only + vt_only + neither
    kappa = None
    if total:
        observed = (both + neither) / total
        p_google = (both + google_only) / total
        p_vt = (both + vt_only) / total
        expected = p_google * p_vt + (1 - p_google) * (1 - p_vt)
        if expected < 1:
            kappa = (observed - expected) / (1 - expected)

    return {
        "methods": method_stats,
        "positives": positives,
        "negatives": negatives,
        "labeled": positives + negatives,
        "unlabeled": unlabeled,
        "not_found_labeled": not_found_labeled,
        "agreement": {
            "both": both, "google_only": google_only, "vt_only": vt_only,
            "neither": neither, "n": total,
            "agreement": ratio(both + neither, total), "kappa": kappa,
        },
        "ages": [
            {"title": b["title"], "n": b["n"],
             "google_rate": ratio(b["g_hit"], b["g_total"]),
             "vt_rate": ratio(b["v_hit"], b["v_total"])}
            for b in ages
        ],
    }


def style_bar_chart(chart, color="36536F"):
    """Читаемое оформление: подписи значений, мягкая сетка, без наложений."""
    chart.legend = None
    chart.gapWidth = 60
    chart.x_axis.delete = False
    chart.y_axis.delete = False

    # Название сверху, не поверх столбцов.
    if chart.title is not None:
        chart.title.overlay = False

    # Подписи значений на столбцах (формат берётся из ячеек-источников).
    chart.dataLabels = DataLabelList()
    chart.dataLabels.showVal = True
    chart.dataLabels.showSerName = False
    chart.dataLabels.showCatName = False
    chart.dataLabels.showLegendKey = False
    chart.dataLabels.showPercent = False

    # Один спокойный цвет и светлая сетка.
    for series in chart.series:
        series.graphicalProperties.solidFill = color
        series.graphicalProperties.line.solidFill = color
    if chart.y_axis.majorGridlines is not None:
        chart.y_axis.majorGridlines.spPr = GraphicalProperties(
            ln=LineProperties(solidFill="D9DEE4")
        )


def write_stats_sheet(wb, stats):
    """Лист «Статистика»: эффективность, согласованность, возраст, примечания."""
    ws = wb.create_sheet("Статистика")
    ws.sheet_view.zoomScale = 90

    navy = "36536F"
    header_fill = PatternFill("solid", fgColor=navy)
    white_fill = PatternFill("solid", fgColor="FFFFFF")
    stripe_fill = PatternFill("solid", fgColor="F4F7FA")
    grey = Side(style="thin", color="C9D2DC")
    border = Border(left=grey, right=grey, top=grey, bottom=grey)

    def put(row, col, value, bold=False, fill=None, fmt=None, color="263442",
            align="center", wrap=False):
        cell = ws.cell(row, col, "—" if value is None else value)
        cell.font = Font(name="Arial", size=10, bold=bold, color=color)
        cell.alignment = Alignment(horizontal=align, vertical="center", wrap_text=wrap)
        cell.border = border
        if fill is not None:
            cell.fill = fill
        if fmt and value is not None:
            cell.number_format = fmt
        return cell

    def header_row(row, titles):
        for col, title in enumerate(titles, 1):
            put(row, col, title, bold=True, fill=header_fill, color="FFFFFF", wrap=True)
        ws.row_dimensions[row].height = 34

    def text_line(row, text, bold=False, height=None, color="263442"):
        ws.merge_cells(start_row=row, start_column=1, end_row=row, end_column=10)
        cell = ws.cell(row, 1, text)
        cell.font = Font(name="Arial", size=10, bold=bold, color=color)
        cell.alignment = Alignment(vertical="center", wrap_text=True)
        if height:
            ws.row_dimensions[row].height = height

    pct = "0.0%"
    row = 1
    text_line(row, "Статистика эффективности", bold=True, height=27, color=navy)
    ws.cell(row, 1).font = Font(name="Arial", size=14, bold=True, color=navy)
    row += 1
    text_line(
        row,
        f"Размеченных ссылок: {stats['labeled']} "
        f"(вредоносных: {stats['positives']}, безопасных: {stats['negatives']}). "
        f"Без метки: {stats['unlabeled']} — в расчёт эффективности не входят.",
        height=21, color="667788"
    )
    row += 2

    # ---------- 1. Эффективность ----------
    methods_first_row = None
    methods_last_row = None
    header_row_num = None
    text_line(row, "1. Эффективность относительно эталонных меток", bold=True, height=21)
    row += 1

    if stats["labeled"] == 0:
        text_line(
            row,
            "Нет размеченных ссылок. Добавь метки в urls.txt в формате "
            "«URL malicious Источник 2026-11-20» или «URL benign Источник», "
            "и эта таблица заполнится.",
            height=34, color="8A681F"
        )
        row += 2
    else:
        header_row_num = row
        header_row(row, [
            "Метод", "TP", "FP", "TN", "FN",
            "Доля обнаружений", "Ложные срабатывания",
            "Точность (precision)", "Общая точность", "Исключено (ошибки)"
        ])
        row += 1
        methods_first_row = row
        for index, item in enumerate(stats["methods"]):
            fill = stripe_fill if index % 2 else white_fill
            put(row, 1, item["title"], fill=fill, align="left")
            for col, key in enumerate(("tp", "fp", "tn", "fn"), 2):
                put(row, col, item[key], fill=fill)
            put(row, 6, item["tpr"], fill=fill, fmt=pct)
            put(row, 7, item["fpr"], fill=fill, fmt=pct)
            put(row, 8, item["precision"], fill=fill, fmt=pct)
            put(row, 9, item["accuracy"], fill=fill, fmt=pct)
            put(row, 10, item["excluded"], fill=fill)
            row += 1
        methods_last_row = row - 1
        row += 1

    # ---------- 2. Согласованность ----------
    agreement = stats["agreement"]
    text_line(row, "2. Согласованность Google и VirusTotal (malicious ≥ 1), все ссылки",
              bold=True, height=21)
    row += 1
    header_row(row, ["Результат", "Ссылок", "Доля"])
    row += 1
    for index, (title, key) in enumerate([
        ("Обнаружили оба", "both"),
        ("Только Google", "google_only"),
        ("Только VirusTotal", "vt_only"),
        ("Не обнаружил никто", "neither"),
    ]):
        fill = stripe_fill if index % 2 else white_fill
        put(row, 1, title, fill=fill, align="left")
        put(row, 2, agreement[key], fill=fill)
        put(row, 3, ratio(agreement[key], agreement["n"]), fill=fill, fmt=pct)
        row += 1
    put(row, 1, "Совпадение мнений", bold=True, align="left")
    put(row, 2, agreement["n"], bold=True)
    put(row, 3, agreement["agreement"], bold=True, fmt=pct)
    row += 1
    put(row, 1, "Коэффициент Коэна (kappa)", bold=True, align="left")
    put(row, 2, None, bold=True)
    put(row, 3, None if agreement["kappa"] is None else round(agreement["kappa"], 3),
        bold=True, fmt="0.000")
    row += 2

    # ---------- 3. Возраст ----------
    text_line(row, "3. Доля обнаружений по возрасту вредоносных ссылок "
                   "(нужна дата в urls.txt)", bold=True, height=21)
    row += 1
    header_row(row, ["Возраст ссылки на момент проверки", "Ссылок",
                     "Google", "VirusTotal (≥ 1)"])
    row += 1
    for index, item in enumerate(stats["ages"]):
        fill = stripe_fill if index % 2 else white_fill
        put(row, 1, item["title"], fill=fill, align="left")
        put(row, 2, item["n"], fill=fill)
        put(row, 3, item["google_rate"], fill=fill, fmt=pct)
        put(row, 4, item["vt_rate"], fill=fill, fmt=pct)
        row += 1
    row += 1

    # ---------- Примечания ----------
    text_line(row, "Примечания к методике", bold=True, height=21)
    row += 1
    notes = [
        "TP — вредоносная ссылка обнаружена; FP — безопасная отмечена как угроза; "
        "TN — безопасная не отмечена; FN — вредоносная пропущена.",
        "VirusTotal: порог считается по числу движков со статусом malicious, "
        "подозрительные (suspicious) в расчёт не входят. Ссылки со статусом NOT_FOUND "
        f"учтены как «не обнаружено» (размеченных таких ссылок: {stats['not_found_labeled']}).",
        "Google Safe Browsing входит в число движков VirusTotal, поэтому сервисы "
        "нельзя считать полностью независимыми.",
        "Ссылки с ошибкой проверки (ERROR_*) исключены из расчёта соответствующего метода.",
        "Выводы справедливы только для данной выборки: они зависят от её состава, "
        "источников меток и свежести ссылок.",
    ]
    for note in notes:
        text_line(row, "• " + note, height=32, color="445566")
        row += 1

    # ---------- Диаграмма ----------
    if methods_first_row is not None and stats["positives"] > 0:
        chart = BarChart()
        chart.type = "col"
        chart.style = 10
        chart.title = "Доля обнаруженных вредоносных ссылок"
        chart.y_axis.title = "Доля обнаружений"
        chart.y_axis.number_format = "0%"
        chart.y_axis.scaling.min = 0
        chart.y_axis.scaling.max = 1
        chart.height = 9
        chart.width = 22
        chart.add_data(
            Reference(ws, min_col=6, min_row=header_row_num, max_row=methods_last_row),
            titles_from_data=True
        )
        chart.set_categories(
            Reference(ws, min_col=1, min_row=methods_first_row, max_row=methods_last_row)
        )
        style_bar_chart(chart)
        ws.add_chart(chart, "L4")

    widths = {"A": 38, "B": 12, "C": 14, "D": 14, "E": 12, "F": 16,
              "G": 18, "H": 18, "I": 16, "J": 16}
    for letter, width in widths.items():
        ws.column_dimensions[letter].width = width

    ws.sheet_properties.pageSetUpPr.fitToPage = True
    ws.page_setup.fitToWidth = 1
    ws.page_setup.fitToHeight = 0
    ws.page_setup.orientation = "landscape"


# ===================== ОФОРМЛЕНИЕ EXCEL =====================
def create_excel_report(csv_filename, xlsx_filename, order=None,
                        domains_csv=None, meta=None):
    """Создаёт Excel-отчёт: лист с результатами и лист со статистикой."""
    meta = meta or {}
    with open(csv_filename, "r", newline="", encoding="utf-8-sig") as file:
        reader = csv.DictReader(file, delimiter=";")
        rows = list(reader)

    # Порядок строк как в urls.txt (после перепроверки ошибок строки
    # иначе оказались бы в конце).
    if order:
        position = {url: i for i, url in enumerate(order)}
        rows.sort(key=lambda r: position.get(r.get("URL", ""), len(position)))

    # Результаты по доменам: {хост: строка}.
    domain_rows = {}
    if domains_csv and os.path.exists(domains_csv):
        with open(domains_csv, "r", newline="", encoding="utf-8-sig") as file:
            for item in csv.DictReader(file, delimiter=";"):
                domain_rows[item.get("Domain", "")] = item

    wb = Workbook()
    ws = wb.active
    ws.title = "Результаты"
    ws.sheet_view.showGridLines = True
    ws.sheet_view.zoomScale = 90

    headers = [
        "№", "URL", "Google Safe Browsing", "VirusTotal (URL)",
        "VT: вредоносные", "VT: подозрительные", "Дата анализа VT (UTC)",
        "Домен (хост)", "VirusTotal (домен)",
        "Домен: вредоносные", "Домен: подозрительные",
        "Метка (эталон)", "Источник"
    ]
    last_col_letter = "M"

    navy = "36536F"
    header_fill = PatternFill("solid", fgColor=navy)
    stripe_fill = PatternFill("solid", fgColor="F4F7FA")
    white_fill = PatternFill("solid", fgColor="FFFFFF")
    thin_grey = Side(style="thin", color="C9D2DC")
    medium_blue = Side(style="thin", color="AAB9C8")
    cell_border = Border(left=thin_grey, right=thin_grey, top=thin_grey, bottom=thin_grey)

    ws.append(["Результаты проверки веб-сайтов"])
    ws.merge_cells(f"A1:{last_col_letter}1")
    ws["A1"].font = Font(name="Arial", size=14, bold=True, color=navy)
    ws["A1"].alignment = Alignment(vertical="center")
    ws.row_dimensions[1].height = 27

    ws.append([
        f"Проверено URL: {len(rows)} | "
        f"Дата отчёта: {datetime.now().strftime('%d.%m.%Y %H:%M')} | "
        f"Отсутствие угроз не гарантирует безопасность; "
        f"статус домена — подсказка, а не вердикт"
    ])
    ws.merge_cells(f"A2:{last_col_letter}2")
    ws["A2"].font = Font(name="Arial", size=10, color="667788")
    ws["A2"].alignment = Alignment(vertical="center")
    ws.row_dimensions[2].height = 21

    ws.append(headers)
    for cell in ws[3]:
        cell.font = Font(name="Arial", size=10, bold=True, color="FFFFFF")
        cell.fill = header_fill
        cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
        cell.border = Border(left=medium_blue, right=medium_blue, top=medium_blue, bottom=medium_blue)
    ws.row_dimensions[3].height = 34

    def count_value(item, key):
        # Для NOT_FOUND и ошибок счётчики пустые: показываем прочерк, а не 0,
        # чтобы «нет данных» не выглядело как «0 угроз».
        value = item.get(key, "")
        if value in (None, ""):
            return "—"
        try:
            return int(value)
        except ValueError:
            return value

    domain_detected = 0

    for index, item in enumerate(rows, 1):
        host = item.get("Domain", "")
        dom = domain_rows.get(host, {})
        dom_status = dom.get("VT_Status") or "—"
        if dom_status == "DETECTED":
            domain_detected += 1

        ws.append([
            index,
            item.get("URL", ""),
            item.get("Google_Status", ""),
            item.get("VirusTotal_Status", ""),
            count_value(item, "VT_Malicious"),
            count_value(item, "VT_Suspicious"),
            format_vt_date(item.get("VT_Last_Analysis_UTC", "")),
            host or "—",
            dom_status,
            count_value(dom, "VT_Malicious"),
            count_value(dom, "VT_Suspicious"),
            LABEL_TITLES.get(meta.get(item.get("URL", ""), {}).get("label", ""), "—"),
            meta.get(item.get("URL", ""), {}).get("source") or "—",
        ])
        row_num = ws.max_row

        for cell in ws[row_num]:
            cell.font = Font(name="Arial", size=10, color="263442")
            cell.fill = stripe_fill if index % 2 == 0 else white_fill
            cell.border = cell_border
            cell.alignment = Alignment(
                horizontal="left" if cell.column in (2, 8, 13) else "center",
                vertical="center",
                wrap_text=True
            )

        # Умеренная цветовая маркировка статусов.
        for col in (3, 4, 9):
            cell = ws.cell(row_num, col)
            status = str(cell.value or "")
            if status == "DETECTED":
                cell.fill = PatternFill("solid", fgColor="FBE8E8")
                cell.font = Font(name="Arial", size=10, bold=True, color="A33A3A")
            elif status in ("NO_MATCH", "NO_DETECTION"):
                cell.fill = PatternFill("solid", fgColor="EAF4ED")
                cell.font = Font(name="Arial", size=10, bold=True, color="39734D")
            elif status == "NOT_FOUND" or status.startswith("ERROR"):
                cell.fill = PatternFill("solid", fgColor="FFF4DE")
                cell.font = Font(name="Arial", size=10, bold=True, color="8A681F")

        ws.row_dimensions[row_num].height = 27

    last_row = ws.max_row

    # Таблица Excel уже содержит собственный автофильтр,
    # поэтому ws.auto_filter.ref НЕ задаём.
    if rows:
        table = Table(displayName="ScanResults", ref=f"A3:{last_col_letter}{last_row}")
        table.tableStyleInfo = TableStyleInfo(
            name="TableStyleMedium2", showFirstColumn=False,
            showLastColumn=False, showRowStripes=False, showColumnStripes=False
        )
        ws.add_table(table)

    # Небольшая сводка справа (по числу ссылок).
    summary_col = 15  # колонка O
    ws.cell(3, summary_col, "Сервис")
    ws.cell(3, summary_col + 1, "Обнаружено")
    g_count = sum(1 for r in rows if r.get("Google_Status") == "DETECTED")
    vt_count = sum(1 for r in rows if r.get("VirusTotal_Status") == "DETECTED")
    ws.cell(4, summary_col, "Google")
    ws.cell(4, summary_col + 1, g_count)
    ws.cell(5, summary_col, "VT (URL)")
    ws.cell(5, summary_col + 1, vt_count)
    ws.cell(6, summary_col, "VT (домен)")
    ws.cell(6, summary_col + 1, domain_detected)
    for row in ws.iter_rows(min_row=3, max_row=6, min_col=summary_col, max_col=summary_col + 1):
        for cell in row:
            cell.font = Font(
                name="Arial", size=9, bold=(cell.row == 3),
                color="FFFFFF" if cell.row == 3 else "263442"
            )
            cell.fill = header_fill if cell.row == 3 else white_fill
            cell.border = cell_border
            cell.alignment = Alignment(horizontal="center", vertical="center")

    # Горизонтальная столбчатая диаграмма.
    # В openpyxl x_axis — ось категорий (сервисы), y_axis — ось значений.
    chart = BarChart()
    chart.type = "bar"
    chart.style = 10
    chart.title = "Обнаружено угроз"
    chart.x_axis.title = "Сервис"
    chart.y_axis.title = "Количество URL"
    chart.x_axis.delete = False
    chart.y_axis.delete = False
    chart.y_axis.scaling.min = 0
    chart.y_axis.number_format = "0"
    chart.height = 8
    chart.width = 16
    chart.add_data(
        Reference(ws, min_col=summary_col + 1, min_row=3, max_row=6),
        titles_from_data=True
    )
    chart.set_categories(Reference(ws, min_col=summary_col, min_row=4, max_row=6))
    style_bar_chart(chart)
    # Порядок как в таблице: Google сверху, шкала значений остаётся внизу.
    chart.x_axis.scaling.orientation = "maxMin"
    chart.y_axis.crosses = "max"
    ws.add_chart(chart, "O8")

    widths = {"A": 6, "B": 55, "C": 23, "D": 18, "E": 16, "F": 18,
              "G": 22, "H": 30, "I": 19, "J": 16, "K": 18,
              "L": 16, "M": 22, "N": 3, "O": 15, "P": 14}
    for letter, width in widths.items():
        ws.column_dimensions[letter].width = width

    ws.freeze_panes = "A4"
    ws.sheet_properties.pageSetUpPr.fitToPage = True
    ws.page_setup.fitToWidth = 1
    ws.page_setup.fitToHeight = 0
    ws.page_setup.orientation = "landscape"
    write_stats_sheet(wb, compute_stats(rows, meta))
    wb.save(xlsx_filename)


def try_create_excel(urls, meta=None):
    """Обновляет Excel, не роняя программу (например, если файл открыт в Excel)."""
    try:
        create_excel_report(
            OUTPUT_FILE, EXCEL_OUTPUT_FILE, order=urls,
            domains_csv=DOMAIN_OUTPUT_FILE, meta=meta
        )
        return True
    except PermissionError:
        print(f"    Excel не обновлён: закрой файл {EXCEL_OUTPUT_FILE}, "
              f"отчёт будет обновлён при следующем сохранении.")
    except Exception as error:
        print(f"    Не удалось создать Excel-отчёт: {error}")
    return False


def count_statuses(path, column):
    counts = Counter()
    try:
        with open(path, "r", newline="", encoding="utf-8-sig") as file:
            for row in csv.DictReader(file, delimiter=";"):
                counts[row.get(column, "")] += 1
    except OSError:
        pass
    return counts


def print_summary():
    """Итоги считаются по CSV, поэтому включают и результаты прошлых запусков."""
    print("\n========== ИТОГИ ==========")

    sections = [
        ("Google Safe Browsing (URL):", OUTPUT_FILE, "Google_Status"),
        ("VirusTotal (URL):", OUTPUT_FILE, "VirusTotal_Status"),
    ]
    if DOMAIN_CHECK_MODE != "off":
        sections.append(
            ("VirusTotal (домены):", DOMAIN_OUTPUT_FILE, "VT_Status")
        )

    for title, path, column in sections:
        print(f"\n{title}")
        for status, count in sorted(count_statuses(path, column).items()):
            print(f"  {status}: {count}")


def main():
    if not GSB_API_KEY or not VT_API_KEY:
        print("Не заданы API-ключи. Установи переменные окружения "
              "GSB_API_KEY и VT_API_KEY (см. комментарий в настройках).")
        return

    if DOMAIN_CHECK_MODE not in ("all", "not_found", "off"):
        print('DOMAIN_CHECK_MODE должен быть "all", "not_found" или "off".')
        return

    try:
        urls, raw_count, duplicate_count, invalid_count, meta = load_urls(INPUT_FILE)
    except FileNotFoundError:
        print(f"Не найден файл {INPUT_FILE}. Положи его рядом со скриптом.")
        return
    except OSError as error:
        print(f"Не удалось прочитать {INPUT_FILE}: {error}")
        return

    if not urls:
        print("В urls.txt не найдено корректных URL.")
        return

    print(f"Исходных строк: {raw_count}")
    print(f"Уникальных URL: {len(urls)}")
    print(f"Уникальных доменов: {len(unique_hosts(urls))}")
    print(f"Дубликатов удалено: {duplicate_count}")
    print(f"Некорректных строк пропущено: {invalid_count}")

    unknown_labels = [m["unknown_label"] for m in meta.values()
                      if m.get("unknown_label") and not m["label"]]
    if unknown_labels:
        print(f"ВНИМАНИЕ: не распознана метка у {len(unknown_labels)} строк "
              f"(например, «{unknown_labels[0]}»). Допустимо: malicious или benign. "
              f"Эти ссылки считаются без метки.")

    labeled_bad = sum(1 for m in meta.values() if m["label"] == "malicious")
    labeled_good = sum(1 for m in meta.values() if m["label"] == "benign")
    if labeled_bad or labeled_good:
        print(f"Размечено: вредоносных — {labeled_bad}, безопасных — {labeled_good}")
    else:
        print("Метки в urls.txt не найдены: статистика эффективности будет пустой "
              "(формат меток описан в настройках).")

    mode_labels = {
        "all": "для всех ссылок",
        "not_found": "только для ссылок со статусом NOT_FOUND",
        "off": "выключена",
    }
    print(f"Проверка доменов: {mode_labels[DOMAIN_CHECK_MODE]}")

    # --- Возобновление: что уже проверено в прошлых запусках ---
    try:
        kept_urls, pending_urls = prepare_csv(
            OUTPUT_FILE, CSV_FIELDNAMES, URL_STATUS_COLS, urls
        )
    except PermissionError:
        print("\nНе удаётся записать CSV-файл результатов. "
              "Закрой его в Excel и запусти программу снова.")
        return
    except OSError as error:
        print(f"\nНе удалось подготовить файл результатов: {error}")
        return

    # Предварительная оценка по уже сохранённым данным (новые NOT_FOUND
    # появятся только после проверки ссылок).
    done_domains = load_complete_rows(
        DOMAIN_OUTPUT_FILE, DOMAIN_FIELDNAMES, DOMAIN_STATUS_COLS
    ) or {}
    pending_hosts = [
        host for host in wanted_domain_hosts(urls) if host not in done_domains
    ]

    if kept_urls:
        print(f"\nУже проверено ранее URL: {len(kept_urls)} (пропускаю).")
    if done_domains:
        print(f"Уже проверено ранее доменов: {len(done_domains)} (пропускаю).")

    if not pending_urls and not pending_hosts:
        print("Всё уже проверено. Обновляю Excel-отчёт.")
        try_create_excel(urls, meta)
        print_summary()
        return

    print(f"К проверке: URL — {len(pending_urls)}, доменов — {len(pending_hosts)}"
          + (" (и ещё домены для новых NOT_FOUND)"
             if DOMAIN_CHECK_MODE == "not_found" and pending_urls else ""))
    print("URL не будут открываться в браузере. "
          "Остановить можно в любой момент (Ctrl+C), "
          "результаты сохранятся, при следующем запуске проверка продолжится.\n")

    checked_urls = 0
    checked_domains = 0
    stopped_reason = None

    try:
        with requests.Session() as session:

            # ---------- Этап 1: ссылки ----------
            with open(OUTPUT_FILE, "a", newline="", encoding="utf-8-sig") as url_file:
                url_writer = csv.writer(url_file, delimiter=";")

                for url in pending_urls:
                    gsb = check_google_safe_browsing(url, session)
                    time.sleep(GSB_DELAY_SECONDS)

                    vt = check_virustotal(url, session)

                    # Квота исчерпана: эту строку не записываем,
                    # чтобы при следующем запуске она проверилась заново.
                    if vt["status"] == "ERROR_QUOTA":
                        stopped_reason = (
                            "исчерпана квота VirusTotal. Запусти программу позже "
                            "(лимит обновляется), проверка продолжится с этого места."
                        )
                        break

                    write_result(url_writer, url, gsb, vt)
                    url_file.flush()
                    checked_urls += 1

                    print(
                        f"[{len(kept_urls) + checked_urls}/{len(urls)}] "
                        f"Google: {gsb['status']} | "
                        f"VirusTotal: {vt['status']} "
                        f"(malicious={vt['malicious']}, "
                        f"suspicious={vt['suspicious']})"
                    )

                    # Периодическое обновление Excel.
                    if checked_urls % EXCEL_EVERY == 0:
                        try_create_excel(urls, meta)

            # ---------- Этап 2: домены ----------
            if stopped_reason is None and DOMAIN_CHECK_MODE != "off":
                # Список пересчитываем: теперь известны и новые NOT_FOUND.
                wanted = wanted_domain_hosts(urls)
                try:
                    _, pending_hosts = prepare_csv(
                        DOMAIN_OUTPUT_FILE, DOMAIN_FIELDNAMES,
                        DOMAIN_STATUS_COLS, wanted, keep_all=True
                    )
                except OSError as error:
                    pending_hosts = []
                    stopped_reason = (
                        f"не удалось записать {DOMAIN_OUTPUT_FILE} "
                        f"(закрой его в Excel): {error}"
                    )

                already_done = len(wanted) - len(pending_hosts)

                if pending_hosts:
                    print("\nПроверка доменов...")
                    with open(DOMAIN_OUTPUT_FILE, "a", newline="",
                              encoding="utf-8-sig") as dom_file:
                        dom_writer = csv.writer(dom_file, delimiter=";")

                        for host in pending_hosts:
                            vt = check_virustotal_domain(host, session)

                            if vt["status"] == "ERROR_QUOTA":
                                stopped_reason = (
                                    "исчерпана квота VirusTotal. Запусти программу "
                                    "позже, проверка доменов продолжится с этого места."
                                )
                                break

                            write_domain_result(dom_writer, host, vt)
                            dom_file.flush()
                            checked_domains += 1

                            print(
                                f"[домен {already_done + checked_domains}/{len(wanted)}] "
                                f"{host}: {vt['status']} "
                                f"(malicious={vt['malicious']}, "
                                f"suspicious={vt['suspicious']})"
                            )

                            if checked_domains % EXCEL_EVERY == 0:
                                try_create_excel(urls, meta)

    except KeyboardInterrupt:
        stopped_reason = "остановлено пользователем (Ctrl+C)."

    # Итоговый Excel в любом случае, в том числе после остановки.
    if try_create_excel(urls, meta):
        print(f"\nExcel-отчёт создан: {EXCEL_OUTPUT_FILE} "
              f"(лист «Статистика» — метрики эффективности)")

    print_summary()
    print(f"\nРезультаты сохранены в {OUTPUT_FILE}"
          + (f" и {DOMAIN_OUTPUT_FILE}" if DOMAIN_CHECK_MODE != "off" else ""))

    if stopped_reason:
        print(f"\nПроверка прервана: {stopped_reason}")
        print(f"Осталось проверить: URL — {len(pending_urls) - checked_urls}, "
              f"доменов — не менее {max(0, len(pending_hosts) - checked_domains)}")

    print("Помни: DETECTED означает обнаружение угрозы, не обязательно фишинга. "
          "Для общих хостингов (github.io и т. п.) статус домена может быть "
          "шумным. Строки с ERROR_* будут перепроверены при следующем запуске.")


if __name__ == "__main__":
    main()
