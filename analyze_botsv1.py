# Анализ логов botsv1: WinEventLog и DNS.
import json
import os
import re
import tempfile
from pathlib import Path

os.environ.setdefault("MPLCONFIGDIR", os.path.join(tempfile.gettempdir(), "mplconfig_botsv1"))

import matplotlib.pyplot as plt
import pandas as pd
import seaborn as sns

BASE = Path(__file__).parent
WIN_SUSPICIOUS = {"4703", "4624", "4656"}

MONTHS = {
    "january": 1, "february": 2, "march": 3, "april": 4, "may": 5, "june": 6,
    "july": 7, "august": 8, "september": 9, "october": 10, "november": 11, "december": 12,
}

EVENT_NAMES = {
    "4624": "успешный вход",
    "4656": "доступ к объекту",
    "4688": "создание процесса",
    "4689": "завершение процесса",
    "4703": "изменение прав пользователя",
}


def load_events():
    with open(BASE / "botsv1.json", encoding="utf-8") as f:
        raw = json.load(f)
    records = [item["result"] for item in raw]
    df = pd.DataFrame(records)

    # В _time указана зона MDT, pandas её не понимает. Берём дату и время без зоны.
    # У DNS-записей _time нет, поэтому собираем время из полей date_*.
    def get_timestamp(row):
        raw_time = row.get("_time")
        if isinstance(raw_time, str) and raw_time:
            raw_time = re.sub(r"\s+[A-Z]{2,4}$", "", raw_time)
            return pd.to_datetime(raw_time, errors="coerce")
        try:
            return pd.Timestamp(
                year=int(row["date_year"]),
                month=MONTHS[str(row["date_month"]).lower()],
                day=int(row["date_mday"]),
                hour=int(row["date_hour"]),
                minute=int(row["date_minute"]),
                second=int(row["date_second"]),
            )
        except (KeyError, ValueError, TypeError):
            return pd.NaT

    df["timestamp"] = df.apply(get_timestamp, axis=1)
    df["EventID"] = df["EventCode"].astype(str)
    df["log_type"] = df["LogName"].apply(lambda x: "DNS" if x == "DNS" else "WinEventLog")
    df["host"] = df["ComputerName"].fillna("")
    df["account"] = df["Account_Name"].apply(
        lambda x: ", ".join(dict.fromkeys(map(str, x)))
        if isinstance(x, list)
        else ("" if pd.isna(x) else str(x))
    )
    return df


def parse_dns(row):
    message = row.get("Message", "")
    query = row.get("QueryName") or ""
    query_type = re.search(r"Query Type:\s*(\S+)", message)
    client_ip = re.search(r"Client IP:\s*(\S+)", message)
    response = re.search(r"Response Code:\s*(\S+)", message)
    return pd.Series(
        {
            "query_name": query,
            "query_type": query_type.group(1) if query_type else "",
            "client_ip": client_ip.group(1) if client_ip else "",
            "response_code": response.group(1) if response else "",
        }
    )


def parse_win(row):
    message = row.get("Message", "")
    process = re.search(r"(?:New Process Name|Process Name):\s*(.+)", message)
    logon_type = re.search(r"Logon Type:\s+(\d+)", message)
    object_name = re.search(r"Object Name:\s*(.+)", message)
    privileges = re.findall(r"\bSe[A-Z]\w+\b", message)
    return pd.Series(
        {
            "process_name": process.group(1).strip() if process else "",
            "logon_type": logon_type.group(1) if logon_type else "",
            "object_name": object_name.group(1).strip() if object_name else "",
            "privileges": ", ".join(dict.fromkeys(privileges)),
        }
    )


def dns_is_suspicious(query):
    q = (query or "").lower()
    if "malicious" in q or "c2" in q or "botnet" in q:
        return True, "Высокий", "Домен похож на C2/вредоносный"
    label = q.split(".")[0]
    if len(label) >= 8 and sum(ch.isdigit() for ch in label) >= 2:
        return True, "Средний", "Домен похож на DGA (случайное имя)"
    return False, "Низкий", "Обычный запрос"


def main():
    df = load_events()
    win = df[df["log_type"] == "WinEventLog"].copy()
    dns = df[df["log_type"] == "DNS"].copy()

    win = pd.concat([win, win.apply(parse_win, axis=1)], axis=1)
    dns = pd.concat([dns, dns.apply(parse_dns, axis=1)], axis=1)

    win.loc[win["process_name"] == "-", "process_name"] = ""
    win["event_name"] = win["EventID"].map(EVENT_NAMES).fillna("событие")
    win["short_process"] = win["process_name"].str.split("\\").str[-1].replace("", "—")
    win["signature"] = win["EventID"] + " / " + win["short_process"]
    win["is_suspicious"] = win["EventID"].isin(WIN_SUSPICIOUS) | (
        (win["EventID"] == "4688") & win["process_name"].str.contains("powershell", case=False, na=False)
    )
    win["risk"] = win["EventID"].map(
        {"4703": "Высокий", "4624": "Средний", "4656": "Средний", "4688": "Низкий", "4689": "Низкий"}
    ).fillna("Низкий")
    win["reason"] = win["EventID"].map(
        {
            "4703": "Изменение прав пользователя, возможная эскалация привилегий",
            "4624": "Сетевой вход, нужно проверить источник и учетную запись",
            "4656": "Запрос доступа к объекту, возможная разведка",
            "4688": "Создание процесса, нужно проверить командную строку",
            "4689": "Завершение процесса",
        }
    ).fillna("")
    win.loc[win["EventID"] == "4688", "risk"] = "Низкий"
    powershell_mask = (win["EventID"] == "4688") & win["process_name"].str.contains(
        "powershell", case=False, na=False
    )
    win.loc[powershell_mask, "risk"] = "Средний"
    win.loc[powershell_mask, "reason"] = "Запуск PowerShell, возможное выполнение команд"

    dns[["is_suspicious", "risk", "reason"]] = dns["query_name"].apply(
        lambda q: pd.Series(dns_is_suspicious(q))
    )
    dns["signature"] = "DNS / " + dns["query_name"]
    win["source_ip"] = win["src"].fillna("")
    dns["source_ip"] = dns["client_ip"].fillna("")

    print("Всего записей:", len(df))
    print("WinEventLog:", len(win), "DNS:", len(dns))
    print("\nEventID в WinEventLog:")
    print(win["EventID"].value_counts().to_string())
    print("\nDNS-запросы:")
    print(dns["query_name"].value_counts().to_string())

    suspicious = pd.concat(
        [
            win[win["is_suspicious"]].assign(log_type="WinEventLog"),
            dns[dns["is_suspicious"]].assign(log_type="DNS"),
        ],
        ignore_index=True,
    )
    suspicious = suspicious.sort_values("timestamp")
    print("\nПодозрительные события:")
    for _, row in suspicious.iterrows():
        if row["log_type"] == "DNS":
            print(f"  {row['timestamp']}  DNS  {row['query_name']}  риск: {row['risk']}")
        else:
            print(
                f"  {row['timestamp']}  {row['EventID']}  {row['host']}  "
                f"{row['event_name']}  риск: {row['risk']}"
            )

    suspicious_cols = [
        "timestamp", "log_type", "EventID", "signature", "host", "account",
        "process_name", "privileges", "query_name", "source_ip", "risk", "reason",
    ]
    suspicious.reindex(columns=suspicious_cols).to_csv(
        BASE / "suspicious_events.csv", index=False, encoding="utf-8-sig"
    )

    sns.set_theme(style="whitegrid")
    plt.rcParams["font.family"] = "DejaVu Sans"

    counts = win["signature"].value_counts().head(10)
    top = counts.reset_index()
    top.columns = ["signature", "count"]
    top["is_suspicious"] = top["signature"].map(
        win.groupby("signature")["is_suspicious"].any()
    )
    colors = ["#d62728" if x else "#4c72b0" for x in top["is_suspicious"]]

    plt.figure(figsize=(11, 6))
    ax = sns.barplot(data=top, x="count", y="signature", hue="signature", palette=colors, legend=False)
    ax.bar_label(ax.containers[0], padding=3)
    plt.title("Топ-10 типов событий WinEventLog (подозрительные выделены красным)")
    plt.xlabel("Количество событий")
    plt.ylabel("EventID / процесс")
    plt.tight_layout()
    plt.savefig(BASE / "win_top10.png", dpi=150)
    plt.close()

    dns_counts = dns.sort_values("is_suspicious", ascending=False).copy()
    dns_counts["count"] = 1
    dns_colors = ["#d62728" if x else "#8c8c8c" for x in dns_counts["is_suspicious"]]
    plt.figure(figsize=(10, 4))
    ax = sns.barplot(
        data=dns_counts,
        x="query_name",
        y="count",
        hue="query_name",
        palette=dns_colors,
        legend=False,
    )
    for bar, label in zip(ax.patches, dns_counts["risk"]):
        ax.annotate(label, (bar.get_x() + bar.get_width() / 2, bar.get_height()),
                    ha="center", va="bottom", fontsize=9)
    plt.title("DNS-запросы: подозрительные и обычные")
    plt.xlabel("Домен")
    plt.ylabel("Количество запросов")
    plt.xticks(rotation=15, ha="right")
    plt.tight_layout()
    plt.savefig(BASE / "dns_queries.png", dpi=150)
    plt.close()

    print("\nСохранено: suspicious_events.csv, win_top10.png, dns_queries.png")


if __name__ == "__main__":
    main()
