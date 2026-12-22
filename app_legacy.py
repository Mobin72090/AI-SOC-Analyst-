import streamlit as st
import json
from alert_analyzer import AlertAnalyzer
from gemini_analyzer import GeminiAnalyzer
from incident_correlator import IncidentCorrelator
from incident_investigator import IncidentInvestigator

# Set page config
st.set_page_config(
    page_title="AI SOC Analyst",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Custom CSS for SOC dashboard look
st.markdown("""
<style>
    .reportview-container {
        background: #0e1117;
    }
    .severity-Critical { color: #ff4b4b; font-weight: bold; }
    .severity-High { color: #ffa421; font-weight: bold; }
    .severity-Medium { color: #faca2b; font-weight: bold; }
    .severity-Low { color: #00c0f2; font-weight: bold; }
    .metric-value { font-size: 1.5rem; font-weight: bold; }
    .incident-card {
        background-color: #1e2129;
        border-radius: 8px;
        padding: 20px;
        margin-bottom: 20px;
        border: 1px solid #333;
    }
    .investigation-panel {
        background-color: #12141a;
        border-radius: 8px;
        padding: 20px;
        margin-top: 30px;
        border-left: 4px solid #00c0f2;
    }
    .disclaimer {
        font-size: 0.8rem;
        color: #888;
        font-style: italic;
        margin-top: 20px;
        padding-top: 10px;
        border-top: 1px solid #333;
    }
</style>
""", unsafe_allow_html=True)

@st.cache_resource
def get_analyzers():
    return AlertAnalyzer("alerts.json"), GeminiAnalyzer(), IncidentCorrelator(), IncidentInvestigator()

def main():
    st.title("🛡️ AI SOC Analyst Triage Dashboard")
    st.markdown("Automated security alert analysis, triage, correlation, and investigation powered by Gemini AI.")
    
    alert_analyzer, gemini_analyzer, incident_correlator, incident_investigator = get_analyzers()
    
    if not gemini_analyzer.configured or not incident_correlator.configured or not incident_investigator.configured:
        st.error("⚠️ GEMINI_API_KEY is not configured in the .env file. AI analysis will not work.")
        
    alerts = alert_analyzer.get_alerts()
    if not alerts:
        st.warning("No valid alerts found in alerts.json.")
        return
        
    tab1, tab2 = st.tabs(["🎯 Individual Alert Triage", "🚨 AI Incident Correlation"])
    
    with tab1:
        st.sidebar.header("Alert Queue")
        alert_options = {f"{a['alert_id']} - {a['event_type']}": a['alert_id'] for a in alerts}
        selected_option = st.sidebar.selectbox("Select an alert to investigate:", list(alert_options.keys()))
        selected_alert_id = alert_options[selected_option]
        alert = alert_analyzer.get_alert_by_id(selected_alert_id)
        
        if alert:
            st.subheader("Raw Alert Details")
            col1, col2, col3 = st.columns(3)
            with col1:
                st.markdown(f"**Alert ID:** {alert['alert_id']}")
                st.markdown(f"**Timestamp:** {alert['timestamp']}")
                st.markdown(f"**Event Type:** {alert['event_type']}")
            with col2:
                st.markdown(f"**Source IP:** {alert['source_ip']}")
                st.markdown(f"**Destination IP:** {alert['destination_ip']}")
                st.markdown(f"**Username:** {alert['username']}")
            with col3:
                severity = alert.get('severity', 'Info')
                st.markdown(f"**Original Severity:** <span class='severity-{severity}'>{severity}</span>", unsafe_allow_html=True)
                st.markdown(f"**Failed Attempts:** {alert['failed_attempts']}")
                st.markdown(f"**Asset:** {alert['affected_asset']}")
                
            st.info(f"**Description:** {alert['description']}")
            st.markdown("---")
            
            st.header("🧠 AI Triage Analysis")
            if st.button("Analyze with Gemini AI", type="primary", key="analyze_single"):
                if not gemini_analyzer.configured:
                    st.error("Cannot analyze: Gemini API key is missing or invalid.")
                else:
                    with st.spinner("Gemini is analyzing the alert and determining risk..."):
                        analysis = gemini_analyzer.analyze_alert(alert)
                        if analysis:
                            st.success("Analysis Complete!")
                            r_col1, r_col2, r_col3, r_col4 = st.columns(4)
                            r_col1.metric("Classification", analysis.get('classification', 'Unknown'))
                            r_col2.metric("Severity", analysis.get('severity', 'Unknown'))
                            r_col3.metric("Risk Score", f"{analysis.get('risk_score', 0)}/100")
                            r_col4.metric("Confidence", f"{analysis.get('confidence', 0)}%")
                            
                            st.markdown(f"### Threat Type: **{analysis.get('threat_type', 'Unknown')}**")
                            st.markdown("#### 📝 Explanation")
                            st.write(analysis.get('explanation', 'No explanation provided.'))
                            
                            col_ev, col_act = st.columns(2)
                            with col_ev:
                                st.markdown("#### 🔍 Evidence Identified")
                                for ev in analysis.get('evidence', []):
                                    st.markdown(f"- {ev}")
                            with col_act:
                                st.markdown("#### 🛡️ Recommended Actions")
                                for act in analysis.get('recommended_actions', []):
                                    st.markdown(f"- {act}")
                        else:
                            st.error("Failed to retrieve analysis from Gemini.")

    with tab2:
        st.header("🚨 AI Incident Correlation")
        st.markdown("Analyze all alerts simultaneously to discover multi-stage attacks and complex threat patterns.")
        
        if 'correlated_incidents' not in st.session_state:
            st.session_state.correlated_incidents = None
            
        if st.button("Correlate All Alerts", type="primary", key="correlate_all"):
            if not incident_correlator.configured:
                st.error("Cannot correlate: Gemini API key is missing.")
            else:
                with st.spinner("Gemini is correlating all alerts to identify incidents..."):
                    result = incident_correlator.correlate_alerts(alerts)
                    if result and "incidents" in result:
                        incidents = result["incidents"]
                        incidents.sort(key=lambda x: x.get('risk_score', 0), reverse=True)
                        st.session_state.correlated_incidents = incidents
                        st.success(f"Correlation Complete! Identified {len(incidents)} potential incident(s).")
                    else:
                        st.error("Correlation failed.")

        if st.session_state.correlated_incidents:
            st.subheader("📋 Investigation Priority")
            
            for inc in st.session_state.correlated_incidents:
                with st.container():
                    st.markdown('<div class="incident-card">', unsafe_allow_html=True)
                    st.markdown(f"### {inc.get('incident_id', 'UNKNOWN')}: {inc.get('title', 'Untitled')}")
                    m1, m2, m3, m4 = st.columns(4)
                    m1.metric("Severity", inc.get('severity', 'Unknown'))
                    m2.metric("Risk Score", f"{inc.get('risk_score', 0)}/100")
                    m3.metric("Confidence", f"{inc.get('confidence', 0)}%")
                    m4.metric("Related Alerts", str(len(inc.get('alert_ids', []))))
                    
                    st.markdown(f"**Attack Pattern:** {inc.get('attack_pattern', 'Unknown')}")
                    st.markdown(f"**Recommended Priority:** {inc.get('recommended_priority', 'Unknown')}")
                    st.markdown('</div>', unsafe_allow_html=True)

            st.markdown("---")
            st.subheader("🔎 Investigate Specific Incident")
            
            incident_options = {f"{i['incident_id']} - {i['title']}": i for i in st.session_state.correlated_incidents}
            selected_inc_key = st.selectbox("Select an incident to investigate deeply:", list(incident_options.keys()))
            selected_incident = incident_options[selected_inc_key]
            
            if st.button("🔎 Investigate Incident", type="primary", key="investigate_incident"):
                if not incident_investigator.configured:
                    st.error("Cannot investigate: Gemini API key is missing.")
                else:
                    associated_alerts = [a for a in alerts if a["alert_id"] in selected_incident.get("alert_ids", [])]
                    
                    with st.spinner(f"Gemini is investigating {selected_incident['incident_id']} and reconstructing the attack story..."):
                        inv = incident_investigator.investigate_incident(selected_incident, associated_alerts)
                        
                        if inv:
                            st.markdown('<div class="investigation-panel">', unsafe_allow_html=True)
                            st.markdown(f"## 🔎 INCIDENT INVESTIGATION")
                            st.markdown(f"### {inv.get('incident_id', 'UNKNOWN')} | {selected_incident.get('title', 'Unknown')}")
                            st.info(f"**Overall Attack Summary:** {inv.get('attack_summary', '')}")
                            
                            st.markdown("### 📅 Attack Timeline")
                            for event in inv.get('timeline', []):
                                st.markdown(f"**{event.get('timestamp', 'Unknown')}** | [{event.get('alert_id', '')}] **{event.get('event', '')}**")
                                st.markdown(f"> *Significance:* {event.get('significance', '')}")
                            
                            col_prog, col_asset = st.columns(2)
                            with col_prog:
                                st.markdown("### 🧩 Attack Progression")
                                for step in inv.get('attack_progression', []):
                                    st.markdown(f"- {step}")
                            with col_asset:
                                st.markdown("### 🖥️ Affected Assets")
                                for asset in inv.get('affected_assets', []):
                                    st.markdown(f"- {asset}")
                                st.markdown("### 👤 Affected Users")
                                for user in inv.get('affected_users', []):
                                    st.markdown(f"- {user}")
                                    
                            st.markdown("### 🎯 MITRE ATT&CK Mapping")
                            for mitre in inv.get('mitre_attack', []):
                                st.markdown(f"- **{mitre.get('technique_id', '')} - {mitre.get('technique_name', '')}**: {mitre.get('reason', '')}")
                                
                            st.markdown("### ⚠️ Why This Incident Is Risky")
                            st.warning(inv.get('risk_explanation', ''))
                            
                            st.markdown("### 🔍 Key Findings")
                            for finding in inv.get('key_findings', []):
                                st.markdown(f"- {finding}")
                                
                            st.markdown("### 🛡️ Recommended Investigation Steps")
                            for step in inv.get('next_investigation_steps', []):
                                st.markdown(f"- {step}")
                                
                            st.markdown('<div class="disclaimer">AI-generated analysis is an investigation aid. Verify findings against authoritative security logs before taking action.</div>', unsafe_allow_html=True)
                            st.markdown('</div>', unsafe_allow_html=True)
                        else:
                            st.error("Failed to generate investigation report from Gemini.")

if __name__ == "__main__":
    main()
