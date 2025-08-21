import asyncio
import streamlit as st
from .ollama_model import OllamaGemmaModel
from typing import Dict, List
import pandas as pd

class IoTSecurityAgent:
    """AI-powered IoT security assessment agent using local Gemma3 model"""
    
    def __init__(self):
        self.model = OllamaGemmaModel()
        
        # System prompt for cybersecurity context
        self.system_prompt = """
        You are an expert cybersecurity analyst specializing in IoT and smart device security.
        Your expertise includes network security, vulnerability assessment, threat hunting, and incident response.
        
        Guidelines:
        - Provide practical, actionable security recommendations
        - Focus on IoT-specific vulnerabilities and threats
        - Use clear, professional language
        - Structure responses with proper headers and bullet points
        - Include specific technical details when relevant
        - Prioritize findings by risk level (Critical, High, Medium, Low)
        """
    
    async def scan_network(self, network_range: str, scan_intensity: str = "Standard") -> str:
        """Perform comprehensive IoT network security assessment"""
        
        prompt = f"""
        **NETWORK SECURITY ASSESSMENT**
        
        Target Network: {network_range}
        Scan Intensity: {scan_intensity}
        
        Perform a comprehensive IoT security assessment and provide a detailed report covering:
        
        ## 1. NETWORK DISCOVERY
        - Identify potential IoT devices in the network range
        - List common IoT device types likely to be found (cameras, sensors, smart appliances)
        - Describe network mapping and device enumeration techniques
        - Explain port scanning strategies for IoT devices
        
        ## 2. VULNERABILITY ANALYSIS
        - **Default Credentials**: Common IoT default username/password combinations to test
        - **Weak Authentication**: Authentication bypass techniques and vulnerabilities
        - **Encryption Flaws**: Unencrypted communications and weak SSL/TLS implementations
        - **Firmware Issues**: Outdated firmware and known CVE vulnerabilities
        - **Protocol Vulnerabilities**: Insecure IoT protocols (HTTP, Telnet, SNMP, UPnP)
        
        ## 3. OWASP IoT TOP 10 ASSESSMENT
        Map findings to OWASP IoT Top 10 categories:
        - I1: Weak, Guessable, or Hardcoded Passwords
        - I2: Insecure Network Services
        - I3: Insecure Ecosystem Interfaces
        - I4: Lack of Secure Update Mechanism
        - I5: Use of Insecure or Outdated Components
        
        ## 4. RISK PRIORITIZATION
        - **CRITICAL**: Immediate threats requiring urgent action
        - **HIGH**: Significant security gaps to address soon
        - **MEDIUM**: Important security improvements to implement
        - **LOW**: Best practice recommendations
        
        ## 5. REMEDIATION RECOMMENDATIONS
        - Network segmentation and VLAN isolation strategies
        - Access control and authentication improvements
        - Encryption and secure communication protocols
        - Monitoring and logging recommendations
        - Incident response procedures
        
        Provide specific, actionable recommendations with technical implementation details.
        """
        
        return await self.model.call(prompt, self.system_prompt)
    
    async def analyze_device(self, device_ip: str, device_type: str = "Unknown") -> str:
        """Deep security analysis of specific IoT device"""
        
        prompt = f"""
        **IoT DEVICE SECURITY ANALYSIS**
        
        Target Device: {device_ip}
        Device Type: {device_type}
        
        Conduct a comprehensive security assessment of this IoT device:
        
        ## 1. DEVICE RECONNAISSANCE
        - **Service Discovery**: Common IoT ports to scan (22, 23, 80, 443, 554, 1900, 5000, 8080, 37777)
        - **Device Fingerprinting**: Methods to identify manufacturer, model, and firmware version
        - **Protocol Analysis**: HTTP/HTTPS, SSH, Telnet, SNMP, UPnP, MQTT protocols
        - **Banner Grabbing**: Service version detection and information disclosure
        
        ## 2. AUTHENTICATION SECURITY TESTING
        - **Default Credentials Testing**:
          * admin/admin, admin/password, admin/12345, admin/""
          * root/root, user/user, guest/guest
          * Device-specific default credentials
        - **Authentication Bypass**: SQL injection, session manipulation, privilege escalation
        - **Session Management**: Cookie security, token validation, session timeout
        - **Multi-Factor Authentication**: MFA implementation assessment
        
        ## 3. WEB INTERFACE SECURITY (if applicable)
        - **Input Validation**: XSS, SQL injection, command injection testing
        - **Access Control**: Authorization flaws and privilege escalation
        - **Session Security**: CSRF protection, secure cookie settings
        - **File Upload Security**: Unrestricted file upload vulnerabilities
        - **Administrative Interfaces**: Hidden admin panels and debug interfaces
        
        ## 4. NETWORK PROTOCOL SECURITY
        - **Encryption Assessment**: SSL/TLS implementation and certificate validation
        - **Wireless Security**: Wi-Fi security configuration (WPA2/WPA3)
        - **Data Transmission**: Unencrypted sensitive data transmission
        - **Network Services**: Unnecessary services and open ports
        
        ## 5. FIRMWARE AND CONFIGURATION
        - **Firmware Analysis**: Version identification and known vulnerability assessment
        - **Update Mechanisms**: Secure firmware update implementation
        - **Configuration Security**: Hardening options and secure defaults
        - **Backup and Recovery**: Configuration backup security
        
        ## 6. EXPLOITATION SCENARIOS
        - **Attack Vectors**: Practical exploitation methods and techniques
        - **Impact Assessment**: Potential damage from successful compromise
        - **Lateral Movement**: Network propagation and privilege escalation paths
        - **Persistence Mechanisms**: Methods for maintaining access
        
        ## 7. MITIGATION STRATEGIES
        - **Immediate Actions**: Critical security fixes to implement now
        - **Configuration Changes**: Secure configuration recommendations
        - **Network Controls**: Firewall rules and network segmentation
        - **Monitoring**: Security logging and anomaly detection setup
        
        Provide detailed technical analysis with specific remediation steps and tools.
        """
        
        return await self.model.call(prompt, self.system_prompt)
    
    async def threat_hunting(self, threat_description: str, analysis_focus: str) -> str:
        """AI-powered threat hunting and intelligence analysis"""
        
        prompt = f"""
        **THREAT HUNTING AND INTELLIGENCE ANALYSIS**
        
        Threat Scenario: {threat_description}
        Analysis Focus: {analysis_focus}
        
        Conduct advanced threat analysis and provide actionable intelligence:
        
        ## 1. THREAT IDENTIFICATION AND CLASSIFICATION
        - **Attack Pattern Analysis**: Identify TTPs (Tactics, Techniques, Procedures)
        - **IoT Threat Landscape**: Common IoT malware families and attack vectors
        - **Indicator Extraction**: Extract IoCs (Indicators of Compromise)
        - **MITRE ATT&CK Mapping**: Map threats to ATT&CK framework for ICS/IoT
        
        ## 2. THREAT INTELLIGENCE CORRELATION
        - **Known Campaigns**: Correlate with documented IoT attack campaigns
        - **Malware Families**: Identify potential IoT malware:
          * Mirai and variants (Satori, Okiru, Masuta)
          * Hajime peer-to-peer botnet
          * IoTroop/Reaper advanced botnet
          * VPNFilter modular malware
          * Dark Nexus IoT botnet
        - **Threat Actor Profiling**: Assess likely threat actor characteristics and motivations
        - **Infrastructure Analysis**: C2 servers, domains, and attack infrastructure patterns
        
        ## 3. IMPACT ASSESSMENT
        - **Immediate Risks**: Direct threats to IoT infrastructure and operations
        - **Data Security Impact**: 
          * Confidentiality: Sensitive data exposure and exfiltration
          * Integrity: Data manipulation and system compromise
          * Availability: Service disruption and denial of service
        - **Operational Impact**: Business disruption and operational technology (OT) effects
        - **Lateral Movement**: Network propagation and cross-system compromise potential
        
        ## 4. ADVANCED THREAT HUNTING
        - **Behavioral Analytics**: Anomalous device behavior patterns to monitor
        - **Network Indicators**: Suspicious traffic patterns and communication anomalies
        - **System Indicators**: Device and system behavioral IoCs
        - **Log Analysis**: Security log patterns and detection signatures
        - **Proactive Hunting**: Continuous monitoring and threat hunting strategies
        
        ## 5. DETECTION AND MONITORING
        - **SIEM Rules**: Security Information and Event Management detection rules
        - **Network Monitoring**: Traffic analysis and anomaly detection
        - **Device Monitoring**: IoT device behavior and performance monitoring
        - **Threat Intelligence Feeds**: Integration with threat intelligence platforms
        
        ## 6. INCIDENT RESPONSE PLAYBOOK
        - **Immediate Containment**: Emergency isolation and threat containment procedures
        - **Investigation Procedures**: Digital forensics and evidence collection steps
        - **Eradication**: Threat removal and system cleaning procedures
        - **Recovery**: System restoration and validation processes
        - **Lessons Learned**: Process improvements and prevention strategies
        
        ## 7. DEFENSIVE COUNTERMEASURES
        - **Preventive Controls**: Security controls to prevent similar attacks
        - **Detective Controls**: Monitoring and alerting improvements
        - **Response Capabilities**: Incident response and recovery enhancements
        - **Long-term Strategy**: Strategic security improvements and resilience building
        
        Provide specific, implementable recommendations with technical details and tools.
        Focus on IoT-specific threats and include practical detection and response guidance.
        """
        
        return await self.model.call(prompt, self.system_prompt)
    
    async def generate_security_report(self, scan_results: List[Dict]) -> str:
        """Generate comprehensive security assessment report"""
        
        prompt = f"""
        **EXECUTIVE SECURITY ASSESSMENT REPORT**
        
        Based on the security assessment results, generate a comprehensive report:
        
        ## EXECUTIVE SUMMARY
        - Overall security posture assessment
        - Key findings and critical vulnerabilities
        - Risk level summary and business impact
        - Priority recommendations
        
        ## DETAILED FINDINGS
        - Technical vulnerability details
        - Exploitation scenarios and proof-of-concepts
        - Risk ratings with CVSS scores where applicable
        - Evidence and supporting documentation
        
        ## REMEDIATION ROADMAP
        - Immediate actions (0-30 days)
        - Short-term improvements (1-3 months)
        - Long-term strategic initiatives (3-12 months)
        - Resource requirements and cost estimates
        
        ## COMPLIANCE AND STANDARDS
        - OWASP IoT Top 10 compliance assessment
        - Industry standard alignment (NIST, ISO 27001)
        - Regulatory compliance considerations
        
        Provide professional, actionable recommendations suitable for both technical teams and executive leadership.
        """
        
        return await self.model.call(prompt, self.system_prompt)
    
    def run_async(self, coro):
        """Helper to run async functions in Streamlit"""
        try:
            loop = asyncio.get_event_loop()
            if loop.is_running():
                # If there's already a running loop, create a new task
                import concurrent.futures
                with concurrent.futures.ThreadPoolExecutor() as executor:
                    future = executor.submit(asyncio.run, coro)
                    return future.result()
            else:
                return loop.run_until_complete(coro)
        except RuntimeError:
            # No event loop running, create a new one
            return asyncio.run(coro)
