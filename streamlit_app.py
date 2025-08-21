import streamlit as st
import asyncio
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import time
from datetime import datetime
from src.iot_security_agent import IoTSecurityAgent
from src.iot_security_tools import SecurityTools
import os

# Page configuration
st.set_page_config(
    page_title="CAI Ollama Gemma3 IoT Security",
    page_icon="🔒",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Custom CSS
st.markdown("""
<style>
    .main-header {
        text-align: center;
        padding: 2rem 0;
        background: linear-gradient(135deg, #4CAF50 0%, #2196F3 100%);
        color: white;
        border-radius: 10px;
        margin-bottom: 2rem;
    }
    
    .status-good { background-color: #d4edda; border-left: 4px solid #28a745; padding: 1rem; border-radius: 5px; }
    .status-warning { background-color: #fff3cd; border-left: 4px solid #ffc107; padding: 1rem; border-radius: 5px; }
    .status-error { background-color: #f8d7da; border-left: 4px solid #dc3545; padding: 1rem; border-radius: 5px; }
    
    .metric-card {
        background: #f8f9fa;
        padding: 1rem;
        border-radius: 8px;
        border-left: 4px solid #007bff;
        margin: 0.5rem 0;
    }
    
    .stButton > button {
        width: 100%;
        border-radius: 8px;
        background: linear-gradient(135deg, #4CAF50 0%, #2196F3 100%);
        color: white;
        font-weight: bold;
        border: none;
    }
</style>
""", unsafe_allow_html=True)

# Initialize session state
if 'agent' not in st.session_state:
    st.session_state.agent = IoTSecurityAgent()
if 'scan_history' not in st.session_state:
    st.session_state.scan_history = []

def main():
    """Main application function"""
    
    # Header
    st.markdown("""
    <div class="main-header">
        <h1>🔒 CAI IoT Security Framework</h1>
        <p>Powered by Local Ollama Gemma3 Model - No API Costs!</p>
    </div>
    """, unsafe_allow_html=True)
    
    # Check Ollama status
    check_ollama_status()
    
    # Sidebar
    with st.sidebar:
        st.header("🛠️ Security Tools")
        
        tool_selection = st.selectbox(
            "Select Assessment Tool:",
            [
                "🌐 Network Security Scan", 
                "🔍 Device Analysis", 
                "🎯 Threat Hunting", 
                "📊 Security Dashboard",
                "⚙️ System Status"
            ]
        )
        
        st.divider()
        
        # Quick reference sections
        st.subheader("📡 IoT Device Types")
        device_df = SecurityTools.get_iot_device_database()
        st.dataframe(device_df[['Category', 'Device', 'Risk']], hide_index=True, use_container_width=True)
        
        st.divider()
        
        st.subheader("🔍 Common IoT Ports")
        port_df = SecurityTools.get_iot_port_reference()
        st.dataframe(port_df[['Port', 'Service', 'Risk']], hide_index=True, use_container_width=True)
    
    # Route to appropriate page
    if tool_selection == "🌐 Network Security Scan":
        network_scan_page()
    elif tool_selection == "🔍 Device Analysis":
        device_analysis_page()
    elif tool_selection == "🎯 Threat Hunting":
        threat_hunting_page()
    elif tool_selection == "📊 Security Dashboard":
        security_dashboard_page()
    elif tool_selection == "⚙️ System Status":
        system_status_page()

def check_ollama_status():
    """Check and display Ollama status"""
    status = SecurityTools.check_ollama_status()
    
    if status["status"] == "running":
        st.sidebar.success("✅ Ollama Running")
    elif status["status"] == "not_installed":
        st.sidebar.error("❌ Ollama Not Installed")
        st.sidebar.info("Install: `curl -fsSL https://ollama.ai/install.sh | sh`")
    else:
        st.sidebar.warning("⚠️ Ollama Issue")
        if status["error"]:
            st.sidebar.text(status["error"])

def network_scan_page():
    """Network security scan interface"""
    st.header("🌐 Network Security Assessment")
    st.write("AI-powered IoT network security analysis using local Gemma3 model")
    
    col1, col2 = st.columns([2, 1])
    
    with col1:
        with st.form("network_scan_form"):
            network_range = st.text_input(
                "Network Range (CIDR):",
                value="192.168.1.0/24",
                help="Enter network range in CIDR notation"
            )
            
            scan_intensity = st.select_slider(
                "Analysis Depth:",
                options=["Quick", "Standard", "Comprehensive"],
                value="Standard",
                help="Higher depth provides more detailed analysis"
            )
            
            include_compliance = st.checkbox("Include OWASP IoT Top 10 Analysis", value=True)
            
            submit_scan = st.form_submit_button("🚀 Start AI Network Analysis")
        
        if submit_scan:
            if not network_range:
                st.error("❌ Please enter a network range")
            elif not SecurityTools.validate_network_range(network_range):
                st.error("❌ Invalid network range format")
            else:
                perform_network_scan(network_range, scan_intensity)
    
    with col2:
        st.info("""
        ### 🎯 Network Analysis Features
        - **Device Discovery**: Identify IoT devices on network
        - **Vulnerability Assessment**: Test for common IoT vulnerabilities
        - **Risk Prioritization**: Categorize findings by severity
        - **OWASP IoT Top 10**: Industry standard vulnerability mapping
        - **Remediation Guidance**: Actionable security recommendations
        
        ### 💡 Analysis Levels
        - **Quick**: Basic IoT security overview
        - **Standard**: Comprehensive vulnerability analysis
        - **Comprehensive**: Deep security research with exploitation scenarios
        """)

def perform_network_scan(network_range: str, intensity: str):
    """Execute network security scan with progress tracking"""
    progress_bar = st.progress(0)
    status_text = st.empty()
    
    try:
        # Progress simulation
        status_text.text("🤖 Initializing Gemma3 model for security analysis...")
        progress_bar.progress(15)
        time.sleep(1)
        
        status_text.text("🔍 AI analyzing network topology and device discovery...")
        progress_bar.progress(35)
        time.sleep(1)
        
        status_text.text("🛡️ AI performing vulnerability assessment...")
        progress_bar.progress(60)
        time.sleep(1)
        
        status_text.text("📊 AI generating risk analysis and recommendations...")
        progress_bar.progress(85)
        
        # Actual AI analysis
        with st.spinner("🧠 Gemma3 analyzing network security..."):
            scan_result = st.session_state.agent.run_async(
                st.session_state.agent.scan_network(network_range, intensity)
            )
        
        progress_bar.progress(100)
        status_text.text("✅ AI network analysis completed!")
        
        # Store in history
        st.session_state.scan_history.append({
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "type": "Network Scan",
            "target": network_range,
            "intensity": intensity,
            "model": "Gemma3"
        })
        
        # Display results
        st.success(f"🎯 Network security analysis completed for {network_range}")
        
        # Create tabs for results
        tab1, tab2, tab3, tab4 = st.tabs(["📋 AI Analysis Report", "📊 Risk Metrics", "🔧 Recommendations", "📈 Visualizations"])
        
        with tab1:
            st.markdown("### 🤖 Gemma3 Security Analysis Report")
            st.markdown(scan_result)
        
        with tab2:
            display_risk_metrics(scan_result)
        
        with tab3:
            display_recommendations()
        
        with tab4:
            display_network_visualizations(scan_result)
        
    except Exception as e:
        st.error(f"❌ Network scan failed: {str(e)}")
        progress_bar.empty()
        status_text.empty()

def device_analysis_page():
    """Device security analysis interface"""
    st.header("🔍 IoT Device Security Analysis")
    st.write("Deep AI-powered security assessment of individual IoT devices")
    
    col1, col2 = st.columns([2, 1])
    
    with col1:
        with st.form("device_analysis_form"):
            device_ip = st.text_input(
                "Device IP Address:",
                value="192.168.1.100",
                help="Enter IP address of target IoT device"
            )
            
            device_type = st.selectbox(
                "Device Type (if known):",
                ["Unknown", "IP Camera", "Smart TV", "Router", "Thermostat", "IoT Hub", "Industrial PLC", "Medical Device"]
            )
            
            analysis_components = st.multiselect(
                "Analysis Components:",
                [
                    "Authentication Security",
                    "Network Protocol Analysis", 
                    "Web Interface Testing",
                    "Firmware Assessment",
                    "Configuration Security",
                    "Default Credentials Check"
                ],
                default=["Authentication Security", "Network Protocol Analysis", "Default Credentials Check"]
            )
            
            submit_analysis = st.form_submit_button("🔬 Start Device Analysis")
        
        if submit_analysis:
            if not device_ip:
                st.error("❌ Please enter device IP address")
            elif not SecurityTools.validate_ip_address(device_ip):
                st.error("❌ Invalid IP address format")
            else:
                perform_device_analysis(device_ip, device_type, analysis_components)
    
    with col2:
        st.info("""
        ### 🎯 Device Analysis Capabilities
        - **Authentication Testing**: Default credentials, weak passwords
        - **Protocol Security**: Encryption, secure communications
        - **Web Interface**: XSS, injection, CSRF vulnerabilities  
        - **Firmware Analysis**: Version checks, known CVEs
        - **Configuration Review**: Security hardening assessment
        
        ### 🔍 Common IoT Vulnerabilities
        - Hardcoded passwords
        - Unencrypted communications
        - Weak authentication
        - Insecure firmware updates
        - Poor access controls
        """)

def perform_device_analysis(device_ip: str, device_type: str, components: list):
    """Execute device security analysis"""
    progress_bar = st.progress(0)
    status_text = st.empty()
    
    try:
        status_text.text("🤖 Starting Gemma3 device analysis...")
        progress_bar.progress(20)
        time.sleep(1)
        
        status_text.text("🔍 AI scanning device services and ports...")
        progress_bar.progress(50)
        time.sleep(1)
        
        status_text.text("🛡️ AI analyzing security configuration...")
        progress_bar.progress(80)
        time.sleep(1)
        
        with st.spinner("🧠 Gemma3 performing deep device analysis..."):
            analysis_result = st.session_state.agent.run_async(
                st.session_state.agent.analyze_device(device_ip, device_type)
            )
        
        progress_bar.progress(100)
        status_text.text("✅ Device analysis completed!")
        
        # Store in history
        st.session_state.scan_history.append({
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "type": "Device Analysis",
            "target": device_ip,
            "device_type": device_type,
            "components": len(components)
        })
        
        st.success(f"🎯 Device analysis completed for {device_ip}")
        
        # Display results
        tab1, tab2, tab3 = st.tabs(["📋 Analysis Report", "📊 Security Metrics", "⚡ Quick Actions"])
        
        with tab1:
            st.markdown("### 🤖 Gemma3 Device Security Analysis")
            st.markdown(analysis_result)
        
        with tab2:
            display_device_metrics(analysis_result, device_ip)
        
        with tab3:
            display_device_actions(device_ip)
        
    except Exception as e:
        st.error(f"❌ Device analysis failed: {str(e)}")
        progress_bar.empty()
        status_text.empty()

def threat_hunting_page():
    """Threat hunting interface"""
    st.header("🎯 AI-Powered Threat Hunting")
    st.write("Advanced threat intelligence using local Gemma3 model")
    
    col1, col2 = st.columns([3, 1])
    
    with col1:
        with st.form("threat_hunting_form"):
            threat_description = st.text_area(
                "Describe Security Concerns:",
                placeholder="""Examples:
• Multiple failed login attempts on IoT cameras
• Unusual outbound network traffic from smart devices  
• Suspicious DNS queries from IoT network segment
• Anomalous device behavior or performance issues
• Potential malware or botnet activity indicators""",
                height=120
            )
            
            analysis_focus = st.selectbox(
                "Analysis Focus:",
                [
                    "General Threat Analysis",
                    "IoT Botnet Investigation",
                    "Network Anomaly Analysis", 
                    "Malware Analysis",
                    "Incident Response Planning",
                    "Advanced Persistent Threats"
                ]
            )
            
            urgency_level = st.select_slider(
                "Threat Urgency:",
                options=["Low", "Medium", "High", "Critical"],
                value="Medium"
            )
            
            include_mitre = st.checkbox("Include MITRE ATT&CK Framework Analysis", value=True)
            
            submit_hunt = st.form_submit_button("🕵️ Start Threat Hunting")
        
        if submit_hunt:
            if not threat_description.strip():
                st.error("❌ Please describe the security concerns")
            else:
                perform_threat_hunting(threat_description, analysis_focus, urgency_level)
    
    with col2:
        st.info("""
        ### 🧠 AI Threat Intelligence
        - **Pattern Recognition**: Advanced threat detection
        - **IoT Malware Analysis**: Mirai, Hajime, IoTroop variants
        - **MITRE ATT&CK Mapping**: Framework-based analysis
        - **Behavioral Analysis**: Anomaly detection
        - **Incident Response**: Step-by-step guidance
        
        ### 🎯 Threat Categories
        - Botnet infections
        - Data exfiltration
        - Lateral movement
        - Privilege escalation
        - Persistence mechanisms
        """)

def perform_threat_hunting(description: str, focus: str, urgency: str):
    """Execute AI-powered threat hunting"""
    with st.spinner("🕵️ Gemma3 analyzing threat patterns and intelligence..."):
        try:
            threat_analysis = st.session_state.agent.run_async(
                st.session_state.agent.threat_hunting(description, focus)
            )
            
            # Store in history
            st.session_state.scan_history.append({
                "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "type": "Threat Hunting",
                "focus": focus,
                "urgency": urgency,
                "description": description[:100] + "..."
            })
            
            st.success("🎯 AI threat analysis completed!")
            
            # Threat metrics
            col1, col2, col3, col4 = st.columns(4)
            with col1:
                st.metric("🚨 Urgency", urgency)
            with col2:
                st.metric("🎯 Focus", focus.split()[0])
            with col3:
                st.metric("🤖 Model", "Gemma3")
            with col4:
                st.metric("⏱️ Response", "Real-time")
            
            # Analysis results
            st.markdown("### 🧠 Gemma3 Threat Intelligence Report")
            st.markdown(threat_analysis)
            
            # OWASP IoT reference
            st.subheader("📋 OWASP IoT Top 10 Reference")
            owasp_df = SecurityTools.get_owasp_iot_top10()
            st.dataframe(owasp_df, hide_index=True, use_container_width=True)
            
        except Exception as e:
            st.error(f"❌ Threat hunting failed: {str(e)}")

def security_dashboard_page():
    """Security operations dashboard"""
    st.header("📊 Security Operations Dashboard")
    st.write("Overview of AI-powered security assessments and system status")
    
    # System metrics
    col1, col2, col3, col4 = st.columns(4)
    
    with col1:
        st.metric("Total Assessments", len(st.session_state.scan_history), delta="All-time")
    with col2:
        network_scans = len([h for h in st.session_state.scan_history if h["type"] == "Network Scan"])
        st.metric("Network Scans", network_scans, delta="Gemma3 powered")
    with col3:
        device_analyses = len([h for h in st.session_state.scan_history if h["type"] == "Device Analysis"])
        st.metric("Device Analyses", device_analyses, delta="Deep security")
    with col4:
        threat_hunts = len([h for h in st.session_state.scan_history if h["type"] == "Threat Hunting"])
        st.metric("Threat Hunts", threat_hunts, delta="AI intelligence")
    
    st.divider()
    
    if st.session_state.scan_history:
        # Recent activity table
        st.subheader("📈 Recent Security Activity")
        history_df = pd.DataFrame(st.session_state.scan_history)
        st.dataframe(history_df, use_container_width=True, hide_index=True)
        
        # Visualizations
        if len(history_df) > 1:
            col1, col2 = st.columns(2)
            
            with col1:
                # Activity distribution
                activity_counts = history_df['type'].value_counts()
                fig_pie = px.pie(
                    values=activity_counts.values,
                    names=activity_counts.index,
                    title="Security Activity Distribution"
                )
                st.plotly_chart(fig_pie, use_container_width=True)
            
            with col2:
                # Timeline analysis
                history_df['date'] = pd.to_datetime(history_df['timestamp']).dt.date
                daily_counts = history_df.groupby('date').size().reset_index(name='count')
                
                fig_line = px.line(
                    daily_counts,
                    x='date',
                    y='count',
                    title="Daily Security Activity Timeline"
                )
                st.plotly_chart(fig_line, use_container_width=True)
        
        # Management actions
        col1, col2, col3 = st.columns(3)
        with col1:
            if st.button("📊 Generate Report"):
                st.success("Report generation feature ready!")
        with col2:
            if st.button("📤 Export Data"):
                st.download_button(
                    label="Download CSV",
                    data=history_df.to_csv(index=False),
                    file_name=f"security_history_{datetime.now().strftime('%Y%m%d')}.csv",
                    mime="text/csv"
                )
        with col3:
            if st.button("🗑️ Clear History"):
                st.session_state.scan_history = []
                st.rerun()
    else:
        st.info("🚀 **Get Started**: No assessments yet. Use the tools to begin AI-powered security analysis!")

def system_status_page():
    """System status and diagnostics"""
    st.header("⚙️ System Status & Diagnostics")
    st.write("Monitor Ollama and Gemma3 model status")
    
    # Ollama status check
    status = SecurityTools.check_ollama_status()
    
    if status["status"] == "running":
        st.markdown('<div class="status-good">✅ Ollama is running and ready</div>', unsafe_allow_html=True)
        
        if status["models"]:
            st.subheader("📦 Available Models")
            st.code(status["models"], language="text")
    
    elif status["status"] == "not_installed":
        st.markdown('<div class="status-error">❌ Ollama is not installed</div>', unsafe_allow_html=True)
        st.subheader("🔧 Installation Instructions")
        st.code("""
# Install Ollama
curl -fsSL https://ollama.ai/install.sh | sh

# Start Ollama service
ollama serve

# Pull Gemma3 model
ollama pull gemma:latest
        """, language="bash")
    
    else:
        st.markdown('<div class="status-warning">⚠️ Ollama status unclear</div>', unsafe_allow_html=True)
        if status["error"]:
            st.error(f"Error: {status['error']}")
    
    st.divider()
    
    # System information
    st.subheader("💻 System Information")
    
    col1, col2 = st.columns(2)
    
    with col1:
        st.markdown("### Application Info")
        st.write(f"**Framework**: CAI IoT Security")
        st.write(f"**AI Model**: Gemma3 (Local)")
        st.write(f"**Interface**: Streamlit")
        st.write(f"**Session**: {len(st.session_state.scan_history)} assessments")
    
    with col2:
        st.markdown("### Model Configuration")
        st.write(f"**Model**: {os.getenv('OLLAMA_MODEL', 'gemma:latest')}")
        st.write(f"**Host**: {os.getenv('OLLAMA_HOST', 'localhost:11434')}")
        st.write(f"**Timeout**: {os.getenv('OLLAMA_TIMEOUT', '120')}s")
        st.write(f"**Status**: {'Ready' if status['status'] == 'running' else 'Not Ready'}")

def display_risk_metrics(analysis_text: str):
    """Display risk analysis metrics"""
    st.markdown("### ⚠️ Risk Assessment Summary")
    
    risk_data = SecurityTools.parse_risk_indicators(analysis_text)
    
    # Risk metric cards
    col1, col2, col3, col4, col5 = st.columns(5)
    
    with col1:
        st.metric("🔴 Critical", risk_data["Critical"])
    with col2:
        st.metric("🟠 High", risk_data["High"])
    with col3:
        st.metric("🟡 Medium", risk_data["Medium"])
    with col4:
        st.metric("🟢 Low", risk_data["Low"])
    with col5:
        st.metric("ℹ️ Info", risk_data["Info"])
    
    # Risk visualization
    if any(risk_data.values()):
        fig = SecurityTools.create_risk_visualization(risk_data)
        st.plotly_chart(fig, use_container_width=True)

def display_recommendations():
    """Display security recommendations"""
    st.markdown("### 🛠️ Security Recommendations")
    
    recommendations = [
        "🔐 Change all default credentials immediately",
        "🌐 Implement network segmentation for IoT devices",
        "🔄 Enable automatic firmware updates where available",
        "📊 Deploy network monitoring and logging",
        "🛡️ Configure firewall rules for IoT traffic",
        "🔍 Regular security assessments and penetration testing"
    ]
    
    for rec in recommendations:
        st.write(f"• {rec}")

def display_network_visualizations(analysis_text: str):
    """Display network analysis visualizations"""
    st.markdown("### 📈 Network Security Visualizations")
    
    # Sample data for demonstration
    port_data = pd.DataFrame({
        'Port': [22, 23, 80, 443, 554, 1900, 8080],
        'Risk_Score': [30, 90, 60, 20, 50, 85, 45],
        'Service': ['SSH', 'Telnet', 'HTTP', 'HTTPS', 'RTSP', 'UPnP', 'HTTP-Alt']
    })
    
    fig = px.bar(
        port_data,
        x='Port',
        y='Risk_Score', 
        color='Risk_Score',
        color_continuous_scale='RdYlGn_r',
        title="Port Risk Assessment"
    )
    st.plotly_chart(fig, use_container_width=True)

def display_device_metrics(analysis_text: str, device_ip: str):
    """Display device security metrics"""
    st.markdown("### 📊 Device Security Metrics")
    
    metrics = SecurityTools.format_security_metrics(analysis_text)
    
    col1, col2, col3 = st.columns(3)
    
    with col1:
        st.metric("🛡️ Security Score", f"{metrics['security_score']}/100")
    with col2:
        st.metric("⚠️ Issues Found", metrics['total_issues'])
    with col3:
        st.metric("🚨 Critical Issues", metrics['critical_issues'])

def display_device_actions(device_ip: str):
    """Display device action buttons"""
    st.markdown("### ⚡ Quick Actions")
    
    col1, col2, col3 = st.columns(3)
    
    with col1:
        if st.button("🔄 Re-scan Device"):
            st.info("Re-scanning functionality ready")
    with col2:
        if st.button("📊 Generate Report"):
            st.info("Report generation ready")
    with col3:
        if st.button("🚨 Create Alert"):
            st.info("Alert creation ready")

if __name__ == "__main__":
    main()
