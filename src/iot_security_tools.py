import pandas as pd
import streamlit as st
import re
import subprocess
import json
from typing import Dict, List, Tuple, Optional
import plotly.express as px
import plotly.graph_objects as go

class SecurityTools:
    """Security analysis tools and utilities for IoT assessment"""
    
    @staticmethod
    def validate_network_range(network_range: str) -> bool:
        """Validate CIDR network range format"""
        pattern = r'^(\d{1,3}\.){3}\d{1,3}\/\d{1,2}$'
        if not re.match(pattern, network_range):
            return False
        
        try:
            ip_part, cidr_part = network_range.split('/')
            ip_octets = ip_part.split('.')
            
            # Validate IP octets (0-255)
            for octet in ip_octets:
                if not (0 <= int(octet) <= 255):
                    return False
            
            # Validate CIDR (0-32)
            if not (0 <= int(cidr_part) <= 32):
                return False
                
            return True
        except:
            return False
    
    @staticmethod
    def validate_ip_address(ip_address: str) -> bool:
        """Validate IP address format"""
        pattern = r'^(\d{1,3}\.){3}\d{1,3}$'
        if not re.match(pattern, ip_address):
            return False
        
        try:
            octets = ip_address.split('.')
            for octet in octets:
                if not (0 <= int(octet) <= 255):
                    return False
            return True
        except:
            return False
    
    @staticmethod
    @st.cache_data
    def get_iot_device_database() -> pd.DataFrame:
        """Get comprehensive IoT device type database"""
        devices_data = [
            {"Category": "Security", "Device": "IP Camera", "Ports": "80,554,8080", "Risk": "High", "Common_Vulns": "Default creds, weak auth"},
            {"Category": "Security", "Device": "DVR/NVR", "Risk": "High", "Ports": "37777,80", "Common_Vulns": "Remote code execution"},
            {"Category": "Smart Home", "Device": "Smart Thermostat", "Ports": "80,443", "Risk": "Medium", "Common_Vulns": "Weak encryption"},
            {"Category": "Smart Home", "Device": "Smart Doorbell", "Ports": "80,443,554", "Risk": "Medium", "Common_Vulns": "Privacy issues"},
            {"Category": "Smart Home", "Device": "IoT Hub", "Ports": "80,443,1900", "Risk": "High", "Common_Vulns": "Protocol vulnerabilities"},
            {"Category": "Industrial", "Device": "PLC", "Ports": "102,502,44818", "Risk": "Critical", "Common_Vulns": "No authentication"},
            {"Category": "Industrial", "Device": "HMI", "Ports": "80,443,5900", "Risk": "High", "Common_Vulns": "Remote access"},
            {"Category": "Network", "Device": "IoT Router", "Ports": "22,23,80,443", "Risk": "Critical", "Common_Vulns": "Firmware vulns"},
            {"Category": "Health", "Device": "Medical Device", "Ports": "80,443", "Risk": "Critical", "Common_Vulns": "Legacy systems"},
            {"Category": "Automotive", "Device": "Connected Car", "Ports": "Various", "Risk": "High", "Common_Vulns": "CAN bus attacks"}
        ]
        return pd.DataFrame(devices_data)
    
    @staticmethod
    @st.cache_data
    def get_iot_port_reference() -> pd.DataFrame:
        """Get IoT port reference with security implications"""
        ports_data = [
            {"Port": 22, "Service": "SSH", "Protocol": "TCP", "Risk": "Medium", "Description": "Secure Shell - Check for weak keys"},
            {"Port": 23, "Service": "Telnet", "Protocol": "TCP", "Risk": "Critical", "Description": "Unencrypted remote access"},
            {"Port": 53, "Service": "DNS", "Protocol": "UDP", "Risk": "Low", "Description": "Domain Name System"},
            {"Port": 80, "Service": "HTTP", "Protocol": "TCP", "Risk": "Medium", "Description": "Web interface - Often unencrypted"},
            {"Port": 443, "Service": "HTTPS", "Protocol": "TCP", "Risk": "Low", "Description": "Secure web interface"},
            {"Port": 502, "Service": "Modbus", "Protocol": "TCP", "Risk": "High", "Description": "Industrial protocol - Often unauth"},
            {"Port": 554, "Service": "RTSP", "Protocol": "TCP", "Risk": "Medium", "Description": "Video streaming protocol"},
            {"Port": 1900, "Service": "UPnP", "Protocol": "UDP", "Risk": "High", "Description": "Universal Plug and Play"},
            {"Port": 1883, "Service": "MQTT", "Protocol": "TCP", "Risk": "Medium", "Description": "IoT messaging protocol"},
            {"Port": 5000, "Service": "HTTP-Alt", "Protocol": "TCP", "Risk": "Medium", "Description": "Alternative HTTP port"},
            {"Port": 8080, "Service": "HTTP-Proxy", "Protocol": "TCP", "Risk": "Medium", "Description": "HTTP alternative"},
            {"Port": 8443, "Service": "HTTPS-Alt", "Protocol": "TCP", "Risk": "Low", "Description": "Alternative HTTPS"},
            {"Port": 37777, "Service": "DVR", "Protocol": "TCP", "Risk": "Critical", "Description": "DVR/Camera - High vuln rate"}
        ]
        return pd.DataFrame(ports_data)
    
    @staticmethod
    @st.cache_data
    def get_owasp_iot_top10() -> pd.DataFrame:
        """Get OWASP IoT Top 10 vulnerabilities"""
        owasp_data = [
            {"ID": "I01", "Vulnerability": "Weak, Guessable, or Hardcoded Passwords", "Risk": "Critical"},
            {"ID": "I02", "Vulnerability": "Insecure Network Services", "Risk": "High"},
            {"ID": "I03", "Vulnerability": "Insecure Ecosystem Interfaces", "Risk": "High"},
            {"ID": "I04", "Vulnerability": "Lack of Secure Update Mechanism", "Risk": "High"},
            {"ID": "I05", "Vulnerability": "Use of Insecure or Outdated Components", "Risk": "High"},
            {"ID": "I06", "Vulnerability": "Insufficient Privacy Protection", "Risk": "Medium"},
            {"ID": "I07", "Vulnerability": "Insecure Data Transfer and Storage", "Risk": "High"},
            {"ID": "I08", "Vulnerability": "Lack of Device Management", "Risk": "Medium"},
            {"ID": "I09", "Vulnerability": "Insecure Default Settings", "Risk": "High"},
            {"ID": "I10", "Vulnerability": "Lack of Physical Hardening", "Risk": "Medium"}
        ]
        return pd.DataFrame(owasp_data)
    
    @staticmethod
    def parse_risk_indicators(analysis_text: str) -> Dict[str, int]:
        """Parse AI analysis to extract and count risk indicators"""
        analysis_lower = analysis_text.lower()
        
        risk_counts = {
            "Critical": 0,
            "High": 0,
            "Medium": 0,
            "Low": 0,
            "Info": 0
        }
        
        # Enhanced keyword-based risk extraction
        critical_keywords = ["critical", "severe", "urgent", "immediate", "exploit"]
        high_keywords = ["high risk", "dangerous", "significant", "major"]
        medium_keywords = ["medium", "moderate", "important", "notable"]
        low_keywords = ["low risk", "minor", "minimal", "informational"]
        info_keywords = ["information", "note", "recommendation", "suggestion"]
        
        for keyword in critical_keywords:
            risk_counts["Critical"] += analysis_lower.count(keyword)
        
        for keyword in high_keywords:
            risk_counts["High"] += analysis_lower.count(keyword)
        
        for keyword in medium_keywords:
            risk_counts["Medium"] += analysis_lower.count(keyword)
        
        for keyword in low_keywords:
            risk_counts["Low"] += analysis_lower.count(keyword)
        
        for keyword in info_keywords:
            risk_counts["Info"] += analysis_lower.count(keyword)
        
        return risk_counts
    
    @staticmethod
    def create_risk_visualization(risk_data: Dict[str, int]) -> go.Figure:
        """Create risk visualization chart"""
        colors = {
            "Critical": "#dc3545",
            "High": "#fd7e14",
            "Medium": "#6610f2", 
            "Low": "#198754",
            "Info": "#6c757d"
        }
        
        fig = go.Figure(data=[
            go.Bar(
                x=list(risk_data.keys()),
                y=list(risk_data.values()),
                marker_color=[colors[risk] for risk in risk_data.keys()],
                text=list(risk_data.values()),
                textposition='auto',
            )
        ])
        
        fig.update_layout(
            title="Security Risk Distribution",
            xaxis_title="Risk Level",
            yaxis_title="Number of Issues",
            showlegend=False,
            height=400
        )
        
        return fig
    
    @staticmethod
    def check_ollama_status() -> Dict[str, any]:
        """Check Ollama service status and available models"""
        try:
            result = subprocess.run(
                ["ollama", "list"], 
                capture_output=True, 
                text=True, 
                timeout=10
            )
            
            if result.returncode == 0:
                return {
                    "status": "running",
                    "models": result.stdout,
                    "error": None
                }
            else:
                return {
                    "status": "error",
                    "models": None,
                    "error": result.stderr
                }
        except subprocess.TimeoutExpired:
            return {
                "status": "timeout",
                "models": None,
                "error": "Ollama command timed out"
            }
        except FileNotFoundError:
            return {
                "status": "not_installed",
                "models": None,
                "error": "Ollama not found. Please install Ollama first."
            }
        except Exception as e:
            return {
                "status": "error",
                "models": None,
                "error": str(e)
            }
    
    @staticmethod
    def format_security_metrics(analysis_text: str) -> Dict[str, any]:
        """Extract and format security metrics from analysis"""
        metrics = {
            "total_issues": analysis_text.lower().count("vulnerability") + analysis_text.lower().count("risk"),
            "critical_issues": analysis_text.lower().count("critical"),
            "devices_mentioned": analysis_text.lower().count("device") + analysis_text.lower().count("ip"),
            "security_score": 100,  # Will be calculated based on findings
            "compliance_score": 85,  # Sample score
        }
        
        # Calculate security score based on issues found
        total_issues = metrics["total_issues"]
        critical_issues = metrics["critical_issues"]
        
        if total_issues > 0:
            # Reduce score based on number and severity of issues
            score_reduction = (critical_issues * 20) + ((total_issues - critical_issues) * 5)
            metrics["security_score"] = max(0, 100 - score_reduction)
        
        return metrics
