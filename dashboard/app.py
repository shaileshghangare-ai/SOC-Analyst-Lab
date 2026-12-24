import streamlit as st
import pandas as pd
import altair as alt
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent

st.set_page_config(
    page_title="SOC Threat Monitor",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ SOC Threat Monitor")
st.caption("Security Operations Center | Windows Event Analysis")

source = BASE / "logs/security_events.csv"

if not source.exists():
    st.error("Security log file not found.")
    st.stop()

df = pd.read_csv(source, encoding="utf-8-sig")
df["Id"] = df["Id"].astype(str)

df["Timestamp"] = pd.to_datetime(
    df["TimeCreated"],
    dayfirst=True,
    errors="coerce"
)

rules = {
    "4624": ("Successful Login", "INFO"),
    "4625": ("Failed Login", "MEDIUM"),
    "4672": ("Special Privileges Assigned", "REVIEW"),
    "4688": ("Process Created", "INFO"),
    "4720": ("New User Account", "REVIEW"),
    "4798": ("User Group Enumeration", "INFO"),
    "1102": ("Audit Log Cleared", "HIGH")
}

df["Description"] = df["Id"].apply(
    lambda x: rules.get(x, ("Unclassified Event", "UNCLASSIFIED"))[0]
)

df["Severity"] = df["Id"].apply(
    lambda x: rules.get(x, ("Unclassified Event", "UNCLASSIFIED"))[1]
)

st.sidebar.header("Security Filters")

search = st.sidebar.text_input("Search Events")

levels = st.sidebar.multiselect(
    "Rule Priority",
    ["HIGH", "MEDIUM", "REVIEW", "INFO", "UNCLASSIFIED"],
    default=["HIGH", "MEDIUM", "REVIEW", "INFO", "UNCLASSIFIED"]
)

if st.sidebar.button("Refresh Dashboard"):
    st.rerun()

filtered = df[df["Severity"].isin(levels)].copy()

if search:
    match = (
        filtered["Id"].str.contains(search, regex=False, case=False)
        | filtered["Description"].str.contains(
            search, regex=False, case=False
        )
    )
    filtered = filtered[match]

counts = filtered["Id"].value_counts()

a, b, c, d = st.columns(4)

a.metric("Total Events", len(filtered))
b.metric("High Priority", int((filtered["Severity"] == "HIGH").sum()))
c.metric("Failed Logins", int(counts.get("4625", 0)))
d.metric("Successful Logins", int(counts.get("4624", 0)))

st.divider()

left, right = st.columns([2, 1])

with left:
    st.subheader("Security Event Distribution")

    events = filtered.groupby("Id").size().reset_index(name="Count")

    chart = alt.Chart(events).mark_bar(
        cornerRadiusTopLeft=4,
        cornerRadiusTopRight=4
    ).encode(
        x=alt.X("Id:N", title="Event ID", sort="-y"),
        y=alt.Y("Count:Q"),
        color=alt.Color("Id:N", legend=None),
        tooltip=["Id", "Count"]
    ).properties(height=320)

    st.altair_chart(chart, width='stretch')

with right:
    st.subheader("Event Priorities")

    severity = filtered.groupby(
        "Severity"
    ).size().reset_index(name="Count")

    donut = alt.Chart(severity).mark_arc(
        innerRadius=65
    ).encode(
        theta="Count:Q",
        color=alt.Color(
            "Severity:N",
            scale=alt.Scale(
                domain=[
                    "HIGH", "MEDIUM", "REVIEW",
                    "INFO", "UNCLASSIFIED"
                ],
                range=[
                    "#dc2626", "#f59e0b", "#8b5cf6",
                    "#16a34a", "#64748b"
                ]
            )
        ),
        tooltip=["Severity", "Count"]
    ).properties(height=320)

    st.altair_chart(donut, width='stretch')

st.subheader("Security Event Timeline")

timeline = (
    filtered.dropna(subset=["Timestamp"])
    .groupby(pd.Grouper(key="Timestamp", freq="15min"))
    .size()
    .reset_index(name="Events")
)

if not timeline.empty:
    trend = alt.Chart(timeline).mark_bar(
        color="#0891b2"
    ).encode(
        x="Timestamp:T",
        y="Events:Q",
        tooltip=["Timestamp", "Events"]
    ).properties(height=240)

    st.altair_chart(trend, width='stretch')
else:
    st.info("No valid timestamps for the selected events.")

st.subheader("Security Event Investigation")

st.dataframe(
    filtered[
        ["TimeCreated", "Id", "Description", "Severity", "RecordId"]
    ],
    width='stretch',
    hide_index=True
)

st.download_button(
    "Download SOC Report",
    filtered.to_csv(index=False),
    file_name="soc_security_report.csv",
    mime="text/csv"
)

st.info(
    "Rule priorities require investigation. "
    "They are not proof of confirmed attacks."
)

st.caption("Developed by Shailesh Ghangare | Cybersecurity Portfolio")
st.divider()
st.subheader("MITRE ATT&CK Investigation Reference")

mitre_rules = [
    ("4625", "T1110", "Brute Force",
     "Investigate repeated suspicious login failures"),

    ("4798", "T1069.001", "Local Groups Discovery",
     "Check process and account context"),

    ("4720", "T1136.001", "Local Account",
     "Verify account creation authorization"),

    ("1102", "T1685.005", "Clear Windows Event Logs",
     "Investigate reason for log clearing")
]

mapping = pd.DataFrame(
    mitre_rules,
    columns=[
        "Event ID", "Technique ID",
        "Technique", "Investigation"
    ]
)

mapping["Observed Events"] = mapping["Event ID"].map(
    df["Id"].value_counts()
).fillna(0).astype(int)

st.dataframe(mapping, width="stretch", hide_index=True)

st.warning(
    "Reference mapping only. Observed event counts "
    "do not establish adversary activity."
)
