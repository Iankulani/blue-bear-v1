#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════════════════════╗
║                                                                              ║
║   ██████╗ ██╗     ██╗   ██╗███████╗    ██████╗ ███████╗ █████╗ ██████╗      ║
║   ██╔══██╗██║     ██║   ██║██╔════╝    ██╔══██╗██╔════╝██╔══██╗██╔══██╗     ║
║   ██████╔╝██║     ██║   ██║█████╗      ██████╔╝█████╗  ███████║██████╔╝     ║
║   ██╔══██╗██║     ██║   ██║██╔══╝      ██╔══██╗██╔══╝  ██╔══██║██╔══██╗     ║
║   ██████╔╝███████╗╚██████╔╝███████╗    ██████╔╝███████╗██║  ██║██║  ██║     ║
║   ╚═════╝ ╚══════╝ ╚═════╝ ╚══════╝    ╚═════╝ ╚══════╝╚═╝  ╚═╝╚═╝  ╚═╝     ║
║                                                                              ║
║                    BLUE-BEAR-V1 - Threat Detection Platform                  ║
║                         Author: Ian Kulani, MSc                              ║
║                              Version: 1.0.0                                  ║
║                                                                              ║
║  A complete cybersecurity threat detection & response platform featuring:   ║
║  • Real-time DoS/DDoS/Doxxing Detection                                    ║
║  • Multi-Platform Bot Integration (Discord, Telegram, Slack, Google Chat)  ║
║  • Web Dashboard with Real-time Monitoring                                 ║
║  • Comprehensive Command Execution (Ping, Traceroute, Nmap, Curl, Netcat,  ║
║    Netsh, SSH, Social Engineering)                                          ║
║  • Threat Intelligence & Alerting                                          ║
║  • Incident Response Automation                                            ║
║  • Log Analysis & Reporting                                                ║
║                                                                              ║
╚══════════════════════════════════════════════════════════════════════════════╝
"""

import os
import sys
import json
import time
import socket
import threading
import subprocess
import requests
import logging
import platform
import psutil
import sqlite3
import ipaddress
import re
import random
import datetime
import signal
import base64
import urllib.parse
import uuid
import struct
import http.client
import ssl
import shutil
import asyncio
import hashlib
import queue
import smtplib
import tempfile
import csv
import xml.etree.ElementTree as ET
import webbrowser
import binascii
import traceback
import warnings
import dataclasses
import typing
import collections
import statistics
import math
import secrets
import string
import textwrap
import difflib
import enum
import numbers
import contextlib
import abc
import atexit
import argparse
import glob
from http.server import BaseHTTPRequestHandler, HTTPServer, SimpleHTTPRequestHandler
from pathlib import Path
from typing import Dict, List, Set, Optional, Tuple, Any, Union, Callable
from dataclasses import dataclass, asdict, field
from concurrent.futures import ThreadPoolExecutor, as_completed
from collections import Counter, defaultdict, deque, OrderedDict
from enum import Enum, auto
from functools import wraps, lru_cache, partial
from abc import ABC, abstractmethod
from datetime import datetime, timedelta
from urllib.parse import urlparse, urljoin, quote, unquote
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart

# =====================
# VERSION & METADATA
# =====================
VERSION = "1.0.0"
NAME = "BLUE-BEAR-V1"
AUTHOR = "Security Operations Team"
DESCRIPTION = "Cyber Security Threat Detection & Response Platform"

# =====================
# COLOR SCHEME (Blue Bear Theme)
# =====================
class Colors:
    """ANSI color codes - Blue Bear Theme (Blue, White, Black)"""
    BLACK = '\033[30m'
    RED = '\033[31m'
    GREEN = '\033[32m'
    YELLOW = '\033[33m'
    BLUE = '\033[34m'
    MAGENTA = '\033[35m'
    CYAN = '\033[36m'
    WHITE = '\033[37m'
    BRIGHT_BLACK = '\033[90m'
    BRIGHT_RED = '\033[91m'
    BRIGHT_GREEN = '\033[92m'
    BRIGHT_YELLOW = '\033[93m'
    BRIGHT_BLUE = '\033[94m'
    BRIGHT_MAGENTA = '\033[95m'
    BRIGHT_CYAN = '\033[96m'
    BRIGHT_WHITE = '\033[97m'
    RESET = '\033[0m'
    BOLD = '\033[1m'
    DIM = '\033[2m'
    UNDERLINE = '\033[4m'
    BLINK = '\033[5m'
    REVERSE = '\033[7m'
    
    # Semantic colors
    SUCCESS = BRIGHT_GREEN
    ERROR = BRIGHT_RED
    WARNING = BRIGHT_YELLOW
    INFO = BRIGHT_CYAN
    PRIMARY = BRIGHT_BLUE
    SECONDARY = BRIGHT_WHITE
    ACCENT = BRIGHT_MAGENTA
    DARK = BRIGHT_BLACK
    BG_BLUE = '\033[44m'
    BG_BLACK = '\033[40m'
    BG_WHITE = '\033[47m'

# =====================
# DEPENDENCY IMPORTS
# =====================

# Discord
try:
    import discord
    from discord.ext import commands, tasks
    DISCORD_AVAILABLE = True
except ImportError:
    DISCORD_AVAILABLE = False

# Telegram
try:
    from telethon import TelegramClient, events
    TELETHON_AVAILABLE = True
except ImportError:
    TELETHON_AVAILABLE = False

# Slack
try:
    from slack_sdk import WebClient
    from slack_sdk.socket_mode import SocketModeClient
    from slack_sdk.socket_mode.request import SocketModeRequest
    SLACK_AVAILABLE = True
except ImportError:
    SLACK_AVAILABLE = False

# Google Chat
try:
    from google.oauth2 import service_account
    from googleapiclient.discovery import build
    GOOGLE_CHAT_AVAILABLE = True
except ImportError:
    GOOGLE_CHAT_AVAILABLE = False

# Web Framework
try:
    from flask import Flask, render_template_string, request, jsonify, session, redirect, url_for, send_file
    from flask_socketio import SocketIO, emit
    from flask_cors import CORS
    WEB_AVAILABLE = True
except ImportError:
    WEB_AVAILABLE = False

# Scapy for packet analysis
try:
    from scapy.all import IP, TCP, UDP, ICMP, Ether, ARP, DNS, DNSQR, sniff, send, sr1
    from scapy.all import conf as scapy_conf
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False

# Paramiko for SSH
try:
    import paramiko
    PARAMIKO_AVAILABLE = True
except ImportError:
    PARAMIKO_AVAILABLE = False

# WHOIS
try:
    import whois
    WHOIS_AVAILABLE = True
except ImportError:
    WHOIS_AVAILABLE = False

# DNS
try:
    import dns.resolver
    import dns.reversename
    DNS_AVAILABLE = True
except ImportError:
    DNS_AVAILABLE = False

# Selenium for WhatsApp
try:
    from selenium import webdriver
    from selenium.webdriver.common.by import By
    from selenium.webdriver.support.ui import WebDriverWait
    from selenium.webdriver.support import expected_conditions as EC
    from selenium.webdriver.chrome.options import Options
    from selenium.webdriver.chrome.service import Service
    from selenium.webdriver.common.keys import Keys
    SELENIUM_AVAILABLE = True
except ImportError:
    SELENIUM_AVAILABLE = False

# =====================
# CONFIGURATION
# =====================
CONFIG_DIR = ".blue_bear_v1"
CONFIG_FILE = os.path.join(CONFIG_DIR, "config.json")
DATABASE_FILE = os.path.join(CONFIG_DIR, "blue_bear_v1.db")
LOG_FILE = os.path.join(CONFIG_DIR, "blue_bear_v1.log")
REPORT_DIR = "blue_bear_reports"
SCAN_RESULTS_DIR = os.path.join(REPORT_DIR, "scans")
THREAT_LOGS_DIR = os.path.join(CONFIG_DIR, "threat_logs")
PHISHING_DIR = os.path.join(CONFIG_DIR, "phishing")
CAPTURED_CREDENTIALS_DIR = os.path.join(CONFIG_DIR, "credentials")
SSH_KEYS_DIR = os.path.join(CONFIG_DIR, "ssh_keys")
TRAFFIC_LOGS_DIR = os.path.join(CONFIG_DIR, "traffic_logs")
NETWORK_MONITOR_DIR = os.path.join(CONFIG_DIR, "network_monitor")
INCIDENT_RESPONSE_DIR = os.path.join(CONFIG_DIR, "incident_response")
SOCIAL_ENGINEERING_DIR = os.path.join(CONFIG_DIR, "social_engineering")
WEB_TEMPLATES_DIR = os.path.join(CONFIG_DIR, "web_templates")
SESSION_DIR = os.path.join(CONFIG_DIR, "sessions")

# Create all directories
directories = [
    CONFIG_DIR, REPORT_DIR, SCAN_RESULTS_DIR, THREAT_LOGS_DIR,
    PHISHING_DIR, CAPTURED_CREDENTIALS_DIR, SSH_KEYS_DIR,
    TRAFFIC_LOGS_DIR, NETWORK_MONITOR_DIR, INCIDENT_RESPONSE_DIR,
    SOCIAL_ENGINEERING_DIR, WEB_TEMPLATES_DIR, SESSION_DIR
]

for directory in directories:
    Path(directory).mkdir(parents=True, exist_ok=True)

# =====================
# LOGGING SETUP
# =====================
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - BLUE-BEAR-V1 - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler(LOG_FILE, encoding='utf-8'),
        logging.StreamHandler(sys.stdout)
    ]
)
logger = logging.getLogger("BlueBearV1")

# =====================
# ENUMS & DATA CLASSES
# =====================

class ThreatType(Enum):
    """Types of cyber security threats"""
    DOS = "Denial of Service"
    DDOS = "Distributed Denial of Service"
    DOXXING = "Doxxing"
    PORT_SCAN = "Port Scanning"
    BRUTE_FORCE = "Brute Force Attack"
    SQL_INJECTION = "SQL Injection"
    XSS = "Cross-Site Scripting"
    CSRF = "Cross-Site Request Forgery"
    MALWARE = "Malware"
    PHISHING = "Phishing"
    RANSOMWARE = "Ransomware"
    MITM = "Man-in-the-Middle"
    SPOOFING = "Spoofing"
    DATA_BREACH = "Data Breach"
    UNAUTHORIZED_ACCESS = "Unauthorized Access"
    PRIVILEGE_ESCALATION = "Privilege Escalation"
    SOCIAL_ENGINEERING = "Social Engineering"
    CREDENTIAL_STUFFING = "Credential Stuffing"
    ZERO_DAY = "Zero-Day Exploit"
    UNKNOWN = "Unknown Threat"

class Severity(Enum):
    """Threat severity levels"""
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

class Platform(Enum):
    """Supported platforms"""
    DISCORD = "discord"
    TELEGRAM = "telegram"
    SLACK = "slack"
    GOOGLE_CHAT = "google_chat"
    WHATSAPP = "whatsapp"
    WEB = "web"
    CLI = "cli"

class CommandCategory(Enum):
    """Command categories"""
    PING = "ping"
    TRACEROUTE = "traceroute"
    NMAP = "nmap"
    CURL = "curl"
    NETCAT = "netcat"
    NETSH = "netsh"
    SSH = "ssh"
    SOCIAL_ENGINEERING = "social_engineering"
    THREAT_DETECTION = "threat_detection"
    SYSTEM = "system"
    HELP = "help"

@dataclass
class CommandResult:
    """Result of command execution"""
    success: bool
    output: str
    execution_time: float
    error: Optional[str] = None
    data: Optional[Dict] = None

@dataclass
class ThreatAlert:
    """Threat alert data"""
    id: str
    timestamp: str
    threat_type: str
    severity: str
    source_ip: str
    target: str
    description: str
    action_taken: str
    resolved: bool = False

@dataclass
class NetworkEvent:
    """Network event data"""
    timestamp: str
    event_type: str
    source_ip: str
    destination_ip: str
    port: int
    protocol: str
    details: str

@dataclass
class SSHConnection:
    """SSH connection data"""
    id: str
    name: str
    host: str
    port: int = 22
    username: str = ""
    password: Optional[str] = None
    key_path: Optional[str] = None
    status: str = "disconnected"
    created_at: str = field(default_factory=lambda: datetime.now().isoformat())

@dataclass
class PhishingLink:
    """Phishing link data"""
    id: str
    platform: str
    url: str
    created_at: str
    clicks: int = 0
    active: bool = True

@dataclass
class CapturedCredential:
    """Captured credential data"""
    id: int
    link_id: str
    timestamp: str
    username: str
    password: str
    ip_address: str
    user_agent: str

# =====================
# DATABASE MANAGER
# =====================
class DatabaseManager:
    """SQLite database manager for Blue-Bear-V1"""
    
    def __init__(self, db_path: str = DATABASE_FILE):
        self.db_path = db_path
        self.conn = sqlite3.connect(db_path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.cursor = self.conn.cursor()
        self._init_tables()
    
    def _init_tables(self):
        """Initialize all database tables"""
        tables = [
            """
            CREATE TABLE IF NOT EXISTS command_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                command TEXT NOT NULL,
                source TEXT DEFAULT 'cli',
                success BOOLEAN DEFAULT 1,
                output TEXT,
                execution_time REAL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS threat_alerts (
                id TEXT PRIMARY KEY,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                threat_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                source_ip TEXT,
                target TEXT,
                description TEXT,
                action_taken TEXT,
                resolved BOOLEAN DEFAULT 0
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS network_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                event_type TEXT NOT NULL,
                source_ip TEXT,
                destination_ip TEXT,
                port INTEGER,
                protocol TEXT,
                details TEXT
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS scan_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                target TEXT NOT NULL,
                scan_type TEXT NOT NULL,
                results TEXT,
                success BOOLEAN DEFAULT 1
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS ssh_connections (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                host TEXT NOT NULL,
                port INTEGER DEFAULT 22,
                username TEXT NOT NULL,
                password_encrypted TEXT,
                key_path TEXT,
                status TEXT DEFAULT 'disconnected',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS phishing_links (
                id TEXT PRIMARY KEY,
                platform TEXT NOT NULL,
                phishing_url TEXT NOT NULL,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                clicks INTEGER DEFAULT 0,
                active BOOLEAN DEFAULT 1
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS captured_credentials (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                phishing_link_id TEXT,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                username TEXT,
                password TEXT,
                ip_address TEXT,
                user_agent TEXT,
                FOREIGN KEY (phishing_link_id) REFERENCES phishing_links(id)
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS platform_status (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                platform TEXT UNIQUE NOT NULL,
                enabled BOOLEAN DEFAULT 0,
                last_connected TIMESTAMP,
                status TEXT,
                error TEXT
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id TEXT UNIQUE NOT NULL,
                platform TEXT NOT NULL,
                username TEXT,
                role TEXT DEFAULT 'user',
                is_authorized BOOLEAN DEFAULT 1,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                last_active TIMESTAMP
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS network_baselines (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                metric_name TEXT NOT NULL,
                value REAL NOT NULL,
                threshold REAL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS incidents (
                id TEXT PRIMARY KEY,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                title TEXT NOT NULL,
                severity TEXT NOT NULL,
                status TEXT DEFAULT 'open',
                description TEXT,
                affected_systems TEXT,
                response_actions TEXT,
                resolved_at TIMESTAMP
            )
            """
        ]
        
        for table_sql in tables:
            try:
                self.cursor.execute(table_sql)
            except Exception as e:
                logger.error(f"Failed to create table: {e}")
        
        self.conn.commit()
    
    def log_command(self, command: str, source: str, success: bool, output: str, execution_time: float):
        """Log command execution"""
        try:
            self.cursor.execute('''
                INSERT INTO command_history (command, source, success, output, execution_time)
                VALUES (?, ?, ?, ?, ?)
            ''', (command, source, success, output[:5000], execution_time))
            self.conn.commit()
        except Exception as e:
            logger.error(f"Failed to log command: {e}")
    
    def log_threat(self, threat_type: str, severity: str, source_ip: str, target: str, description: str, action_taken: str = "detected"):
        """Log threat alert"""
        try:
            threat_id = str(uuid.uuid4())[:8]
            self.cursor.execute('''
                INSERT INTO threat_alerts (id, threat_type, severity, source_ip, target, description, action_taken)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            ''', (threat_id, threat_type, severity, source_ip, target, description, action_taken))
            self.conn.commit()
            return threat_id
        except Exception as e:
            logger.error(f"Failed to log threat: {e}")
            return None
    
    def log_network_event(self, event_type: str, source_ip: str, destination_ip: str, port: int, protocol: str, details: str):
        """Log network event"""
        try:
            self.cursor.execute('''
                INSERT INTO network_events (event_type, source_ip, destination_ip, port, protocol, details)
                VALUES (?, ?, ?, ?, ?, ?)
            ''', (event_type, source_ip, destination_ip, port, protocol, details))
            self.conn.commit()
        except Exception as e:
            logger.error(f"Failed to log network event: {e}")
    
    def log_scan(self, target: str, scan_type: str, results: Dict, success: bool):
        """Log scan results"""
        try:
            self.cursor.execute('''
                INSERT INTO scan_results (target, scan_type, results, success)
                VALUES (?, ?, ?, ?)
            ''', (target, scan_type, json.dumps(results), success))
            self.conn.commit()
        except Exception as e:
            logger.error(f"Failed to log scan: {e}")
    
    def get_threats(self, limit: int = 50) -> List[Dict]:
        """Get recent threats"""
        try:
            self.cursor.execute('''
                SELECT * FROM threat_alerts ORDER BY timestamp DESC LIMIT ?
            ''', (limit,))
            return [dict(row) for row in self.cursor.fetchall()]
        except Exception as e:
            logger.error(f"Failed to get threats: {e}")
            return []
    
    def get_command_history(self, limit: int = 50) -> List[Dict]:
        """Get command history"""
        try:
            self.cursor.execute('''
                SELECT * FROM command_history ORDER BY timestamp DESC LIMIT ?
            ''', (limit,))
            return [dict(row) for row in self.cursor.fetchall()]
        except Exception as e:
            logger.error(f"Failed to get command history: {e}")
            return []
    
    def get_network_events(self, limit: int = 100) -> List[Dict]:
        """Get recent network events"""
        try:
            self.cursor.execute('''
                SELECT * FROM network_events ORDER BY timestamp DESC LIMIT ?
            ''', (limit,))
            return [dict(row) for row in self.cursor.fetchall()]
        except Exception as e:
            logger.error(f"Failed to get network events: {e}")
            return []
    
    def get_statistics(self) -> Dict:
        """Get database statistics"""
        stats = {}
        try:
            self.cursor.execute('SELECT COUNT(*) FROM command_history')
            stats['total_commands'] = self.cursor.fetchone()[0]
            
            self.cursor.execute('SELECT COUNT(*) FROM threat_alerts')
            stats['total_threats'] = self.cursor.fetchone()[0]
            
            self.cursor.execute('SELECT COUNT(*) FROM threat_alerts WHERE resolved = 0')
            stats['active_threats'] = self.cursor.fetchone()[0]
            
            self.cursor.execute('SELECT COUNT(*) FROM scan_results')
            stats['total_scans'] = self.cursor.fetchone()[0]
            
            self.cursor.execute('SELECT COUNT(*) FROM ssh_connections')
            stats['ssh_connections'] = self.cursor.fetchone()[0]
            
            self.cursor.execute('SELECT COUNT(*) FROM network_events')
            stats['network_events'] = self.cursor.fetchone()[0]
            
            # Threat severity breakdown
            self.cursor.execute('SELECT severity, COUNT(*) FROM threat_alerts GROUP BY severity')
            stats['threat_severity'] = {row[0]: row[1] for row in self.cursor.fetchall()}
            
        except Exception as e:
            logger.error(f"Failed to get statistics: {e}")
        
        return stats
    
    def close(self):
        """Close database connection"""
        try:
            if self.conn:
                self.conn.close()
        except Exception as e:
            logger.error(f"Error closing database: {e}")

# =====================
# COMMAND EXECUTOR
# =====================
class CommandExecutor:
    """Execute system commands with timeout and logging"""
    
    @staticmethod
    def execute(cmd: List[str], timeout: int = 60, shell: bool = False) -> Dict[str, Any]:
        """Execute command and return result"""
        start_time = time.time()
        
        try:
            if shell:
                result = subprocess.run(
                    ' '.join(cmd) if isinstance(cmd, list) else cmd,
                    shell=True,
                    capture_output=True,
                    text=True,
                    timeout=timeout,
                    encoding='utf-8',
                    errors='ignore'
                )
            else:
                result = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=timeout,
                    encoding='utf-8',
                    errors='ignore'
                )
            
            execution_time = time.time() - start_time
            
            return {
                'success': result.returncode == 0,
                'output': result.stdout if result.stdout else result.stderr,
                'error': None if result.returncode == 0 else result.stderr,
                'exit_code': result.returncode,
                'execution_time': execution_time
            }
            
        except subprocess.TimeoutExpired:
            return {
                'success': False,
                'output': f"Command timed out after {timeout} seconds",
                'error': 'Timeout',
                'exit_code': -1,
                'execution_time': timeout
            }
        except Exception as e:
            return {
                'success': False,
                'output': str(e),
                'error': str(e),
                'exit_code': -1,
                'execution_time': time.time() - start_time
            }

# =====================
# THREAT DETECTION ENGINE
# =====================
class ThreatDetectionEngine:
    """Real-time threat detection engine for DoS, DDoS, Doxxing, and other threats"""
    
    def __init__(self, db: DatabaseManager):
        self.db = db
        self.running = False
        self.monitoring = False
        self.baselines = {}
        self.alert_callbacks = []
        self.detection_thresholds = {
            'packet_rate_threshold': 1000,  # packets per second
            'connection_rate_threshold': 100,  # connections per second
            'bandwidth_threshold': 100000000,  # 100 Mbps
            'failed_login_threshold': 5,  # failed logins per minute
            'port_scan_threshold': 10,  # ports scanned per second
            'syn_flood_threshold': 500,  # SYN packets per second
            'icmp_flood_threshold': 500,  # ICMP packets per second
            'http_flood_threshold': 200,  # HTTP requests per second
            'doxxing_keywords': ['social security', 'ssn', 'credit card', 'password', 'address', 'phone number', 'email', 'bank account', 'driver license', 'passport']
        }
        self.packet_counts = defaultdict(int)
        self.connection_counts = defaultdict(int)
        self.failed_logins = defaultdict(int)
        self.port_scan_tracker = defaultdict(set)
        self.traffic_history = deque(maxlen=1000)
        self.last_cleanup = time.time()
    
    def register_alert_callback(self, callback: Callable):
        """Register callback for threat alerts"""
        self.alert_callbacks.append(callback)
    
    def trigger_alert(self, threat: ThreatAlert):
        """Trigger threat alert"""
        logger.warning(f"THREAT ALERT: {threat.threat_type} - {threat.severity} - {threat.source_ip}")
        
        # Save to database
        self.db.log_threat(
            threat.threat_type,
            threat.severity,
            threat.source_ip,
            threat.target,
            threat.description,
            threat.action_taken
        )
        
        # Notify callbacks
        for callback in self.alert_callbacks:
            try:
                callback(threat)
            except Exception as e:
                logger.error(f"Alert callback error: {e}")
    
    def start_monitoring(self):
        """Start network monitoring for threats"""
        if self.monitoring:
            return {'success': False, 'output': 'Monitoring already active'}
        
        if not SCAPY_AVAILABLE:
            return {'success': False, 'output': 'Scapy not installed. Install with: pip install scapy'}
        
        self.monitoring = True
        self.running = True
        
        # Start monitoring thread
        monitor_thread = threading.Thread(target=self._monitor_packets, daemon=True)
        monitor_thread.start()
        
        # Start cleanup thread
        cleanup_thread = threading.Thread(target=self._cleanup_loop, daemon=True)
        cleanup_thread.start()
        
        return {'success': True, 'output': 'Threat detection monitoring started'}
    
    def stop_monitoring(self):
        """Stop network monitoring"""
        self.monitoring = False
        self.running = False
        return {'success': True, 'output': 'Threat detection monitoring stopped'}
    
    def _monitor_packets(self):
        """Monitor network packets for threats"""
        try:
            from scapy.all import sniff, IP, TCP, UDP, ICMP
            
            def packet_handler(packet):
                if not self.monitoring:
                    return
                
                try:
                    if IP in packet:
                        src_ip = packet[IP].src
                        dst_ip = packet[IP].dst
                        
                        # Track packet counts
                        self.packet_counts[src_ip] += 1
                        
                        # Detect SYN flood
                        if TCP in packet:
                            flags = packet[TCP].flags
                            if flags & 0x02:  # SYN flag
                                self._detect_syn_flood(src_ip, dst_ip, packet[TCP].dport)
                            elif flags & 0x01:  # FIN flag
                                pass
                            
                            # Track connection attempts
                            if flags & 0x02:  # SYN
                                self.connection_counts[src_ip] += 1
                        
                        # Detect ICMP flood
                        if ICMP in packet:
                            self._detect_icmp_flood(src_ip, dst_ip)
                        
                        # Detect port scan
                        if TCP in packet:
                            port = packet[TCP].dport
                            self._detect_port_scan(src_ip, port)
                        
                        # Detect UDP flood
                        if UDP in packet:
                            self._detect_udp_flood(src_ip, dst_ip, packet[UDP].dport)
                        
                        # Log network event
                        protocol = "TCP" if TCP in packet else "UDP" if UDP in packet else "ICMP" if ICMP in packet else "OTHER"
                        port = packet[TCP].dport if TCP in packet else packet[UDP].dport if UDP in packet else 0
                        
                        self.db.log_network_event(
                            "packet_captured",
                            src_ip,
                            dst_ip,
                            port,
                            protocol,
                            f"Packet size: {len(packet)} bytes"
                        )
                        
                except Exception as e:
                    logger.error(f"Packet handler error: {e}")
            
            # Start sniffing
            sniff(prn=packet_handler, store=False)
            
        except Exception as e:
            logger.error(f"Monitor error: {e}")
            self.monitoring = False
    
    def _detect_syn_flood(self, src_ip: str, dst_ip: str, dst_port: int):
        """Detect SYN flood attack"""
        if self.connection_counts[src_ip] > self.detection_thresholds['syn_flood_threshold']:
            threat = ThreatAlert(
                id=str(uuid.uuid4())[:8],
                timestamp=datetime.now().isoformat(),
                threat_type=ThreatType.DOS.value,
                severity=Severity.HIGH.value,
                source_ip=src_ip,
                target=f"{dst_ip}:{dst_port}",
                description=f"SYN flood detected: {self.connection_counts[src_ip]} SYN packets/sec",
                action_taken="Rate limiting recommended"
            )
            self.trigger_alert(threat)
            self.connection_counts[src_ip] = 0  # Reset after alert
    
    def _detect_icmp_flood(self, src_ip: str, dst_ip: str):
        """Detect ICMP flood attack"""
        if self.packet_counts[src_ip] > self.detection_thresholds['icmp_flood_threshold']:
            threat = ThreatAlert(
                id=str(uuid.uuid4())[:8],
                timestamp=datetime.now().isoformat(),
                threat_type=ThreatType.DOS.value,
                severity=Severity.HIGH.value,
                source_ip=src_ip,
                target=dst_ip,
                description=f"ICMP flood detected: {self.packet_counts[src_ip]} packets/sec",
                action_taken="ICMP rate limiting recommended"
            )
            self.trigger_alert(threat)
    
    def _detect_udp_flood(self, src_ip: str, dst_ip: str, dst_port: int):
        """Detect UDP flood attack"""
        if self.packet_counts[src_ip] > self.detection_thresholds['packet_rate_threshold']:
            threat = ThreatAlert(
                id=str(uuid.uuid4())[:8],
                timestamp=datetime.now().isoformat(),
                threat_type=ThreatType.DOS.value,
                severity=Severity.MEDIUM.value,
                source_ip=src_ip,
                target=f"{dst_ip}:{dst_port}",
                description=f"UDP flood detected: {self.packet_counts[src_ip]} packets/sec",
                action_taken="UDP rate limiting recommended"
            )
            self.trigger_alert(threat)
    
    def _detect_port_scan(self, src_ip: str, port: int):
        """Detect port scanning activity"""
        self.port_scan_tracker[src_ip].add(port)
        
        if len(self.port_scan_tracker[src_ip]) > self.detection_thresholds['port_scan_threshold']:
            threat = ThreatAlert(
                id=str(uuid.uuid4())[:8],
                timestamp=datetime.now().isoformat(),
                threat_type=ThreatType.PORT_SCAN.value,
                severity=Severity.MEDIUM.value,
                source_ip=src_ip,
                target="Multiple ports",
                description=f"Port scan detected: {len(self.port_scan_tracker[src_ip])} ports scanned",
                action_taken="Block source IP recommended"
            )
            self.trigger_alert(threat)
            self.port_scan_tracker[src_ip].clear()
    
    def _cleanup_loop(self):
        """Periodically clean up tracking data"""
        while self.running:
            time.sleep(60)
            try:
                current_time = time.time()
                if current_time - self.last_cleanup > 60:
                    self.packet_counts.clear()
                    self.connection_counts.clear()
                    self.failed_logins.clear()
                    self.last_cleanup = current_time
            except Exception as e:
                logger.error(f"Cleanup error: {e}")
    
    def check_doxxing_content(self, content: str, source: str) -> Dict[str, Any]:
        """Check content for doxxing indicators"""
        found_keywords = []
        content_lower = content.lower()
        
        for keyword in self.detection_thresholds['doxxing_keywords']:
            if keyword in content_lower:
                found_keywords.append(keyword)
        
        if found_keywords:
            threat = ThreatAlert(
                id=str(uuid.uuid4())[:8],
                timestamp=datetime.now().isoformat(),
                threat_type=ThreatType.DOXXING.value,
                severity=Severity.HIGH.value,
                source_ip=source,
                target="Content",
                description=f"Potential doxxing content detected with keywords: {', '.join(found_keywords)}",
                action_taken="Content flagged for review"
            )
            self.trigger_alert(threat)
            
            return {
                'doxxing_detected': True,
                'keywords_found': found_keywords,
                'severity': 'HIGH',
                'threat_id': threat.id
            }
        
        return {'doxxing_detected': False}
    
    def analyze_traffic(self, interface: str = None, duration: int = 10) -> Dict[str, Any]:
        """Analyze network traffic for threats"""
        if not SCAPY_AVAILABLE:
            return {'success': False, 'output': 'Scapy not installed'}
        
        try:
            from scapy.all import sniff, IP, TCP, UDP, ICMP
            
            packets = sniff(iface=interface, timeout=duration, store=True)
            
            analysis = {
                'total_packets': len(packets),
                'protocols': Counter(),
                'source_ips': Counter(),
                'destination_ips': Counter(),
                'ports': Counter(),
                'threats_detected': []
            }
            
            for packet in packets:
                if IP in packet:
                    analysis['source_ips'][packet[IP].src] += 1
                    analysis['destination_ips'][packet[IP].dst] += 1
                    
                    if TCP in packet:
                        analysis['protocols']['TCP'] += 1
                        analysis['ports'][packet[TCP].dport] += 1
                    elif UDP in packet:
                        analysis['protocols']['UDP'] += 1
                        analysis['ports'][packet[UDP].dport] += 1
                    elif ICMP in packet:
                        analysis['protocols']['ICMP'] += 1
                    else:
                        analysis['protocols']['OTHER'] += 1
            
            # Detect anomalies
            total = analysis['total_packets']
            if total > 0:
                for ip, count in analysis['source_ips'].most_common(5):
                    if count / total > 0.5:  # More than 50% from single IP
                        analysis['threats_detected'].append({
                            'type': 'POSSIBLE_DOS',
                            'source_ip': ip,
                            'packet_count': count,
                            'percentage': (count / total) * 100
                        })
                
                # Check protocol distribution
                if analysis['protocols'].get('ICMP', 0) / total > 0.8:
                    analysis['threats_detected'].append({
                        'type': 'ICMP_FLOOD',
                        'description': 'High ICMP traffic detected'
                    })
            
            return {
                'success': True,
                'output': analysis,
                'duration': duration
            }
            
        except Exception as e:
            return {'success': False, 'output': str(e)}

# =====================
# NETWORK MONITOR
# =====================
class NetworkMonitor:
    """Network monitoring for anomaly detection"""
    
    def __init__(self, db: DatabaseManager):
        self.db = db
        self.running = False
        self.monitoring_thread = None
        self.baseline_stats = {}
        self.alert_threshold = 0.3  # 30% deviation triggers alert
    
    def start(self):
        """Start network monitoring"""
        if self.running:
            return {'success': False, 'output': 'Network monitor already running'}
        
        self.running = True
        self.monitoring_thread = threading.Thread(target=self._monitor_loop, daemon=True)
        self.monitoring_thread.start()
        
        return {'success': True, 'output': 'Network monitor started'}
    
    def stop(self):
        """Stop network monitoring"""
        self.running = False
        return {'success': True, 'output': 'Network monitor stopped'}
    
    def _monitor_loop(self):
        """Main monitoring loop"""
        while self.running:
            try:
                # Get network statistics
                net_io = psutil.net_io_counters()
                connections = psutil.net_connections()
                
                stats = {
                    'bytes_sent': net_io.bytes_sent,
                    'bytes_recv': net_io.bytes_recv,
                    'packets_sent': net_io.packets_sent,
                    'packets_recv': net_io.packets_recv,
                    'connection_count': len(connections),
                    'timestamp': datetime.now().isoformat()
                }
                
                # Store in database
                self.db.log_network_event(
                    'stats_update',
                    'localhost',
                    'localhost',
                    0,
                    'SYSTEM',
                    json.dumps(stats)
                )
                
                # Check for anomalies
                self._check_anomalies(stats)
                
                time.sleep(10)  # Check every 10 seconds
                
            except Exception as e:
                logger.error(f"Network monitor error: {e}")
                time.sleep(5)
    
    def _check_anomalies(self, stats: Dict):
        """Check for network anomalies"""
        try:
            # Check connection count
            if stats['connection_count'] > 1000:
                self.db.log_threat(
                    ThreatType.DOS.value,
                    Severity.HIGH.value,
                    'localhost',
                    'system',
                    f"High connection count: {stats['connection_count']} connections",
                    "Connection monitoring"
                )
            
            # Check packet rates
            if not hasattr(self, '_last_stats'):
                self._last_stats = stats
                return
            
            time_diff = (datetime.fromisoformat(stats['timestamp']) - 
                        datetime.fromisoformat(self._last_stats['timestamp'])).total_seconds()
            
            if time_diff > 0:
                packet_rate = (stats['packets_recv'] - self._last_stats['packets_recv']) / time_diff
                byte_rate = (stats['bytes_recv'] - self._last_stats['bytes_recv']) / time_diff
                
                if packet_rate > 10000:  # 10k packets per second
                    self.db.log_threat(
                        ThreatType.DOS.value,
                        Severity.HIGH.value,
                        'external',
                        'system',
                        f"High packet rate: {packet_rate:.0f} packets/sec",
                        "Traffic analysis initiated"
                    )
                
                if byte_rate > 100000000:  # 100 Mbps
                    self.db.log_threat(
                        ThreatType.DDOS.value,
                        Severity.CRITICAL.value,
                        'external',
                        'system',
                        f"High bandwidth usage: {byte_rate/1000000:.1f} Mbps",
                        "Bandwidth throttling recommended"
                    )
            
            self._last_stats = stats
            
        except Exception as e:
            logger.error(f"Anomaly check error: {e}")

# =====================
# COMMAND HANDLER
# =====================
class CommandHandler:
    """Unified command handler for all platforms"""
    
    def __init__(self, db: DatabaseManager, threat_engine: ThreatDetectionEngine, network_monitor: NetworkMonitor):
        self.db = db
        self.threat_engine = threat_engine
        self.network_monitor = network_monitor
        self.ssh_clients = {}
        self.running = True
    
    def execute_command(self, command: str, source: str = "cli") -> Dict[str, Any]:
        """Execute command and return result"""
        start_time = time.time()
        
        parts = command.strip().split()
        if not parts:
            return {'success': False, 'output': 'Empty command'}
        
        cmd = parts[0].lower()
        args = parts[1:]
        
        result = self._dispatch_command(cmd, args)
        execution_time = time.time() - start_time
        
        self.db.log_command(command, source, result.get('success', False), 
                           str(result.get('output', ''))[:5000], execution_time)
        
        result['execution_time'] = execution_time
        return result
    
    def _dispatch_command(self, cmd: str, args: List[str]) -> Dict[str, Any]:
        """Dispatch command to appropriate handler"""
        
        # ===== PING COMMANDS =====
        if cmd in ['ping', 'ping6', 'fping', 'hping', 'nping']:
            return self._execute_ping(cmd, args)
        
        # ===== TRACEROUTE COMMANDS =====
        elif cmd in ['traceroute', 'tracert', 'tracepath', 'mtr', 'tcptraceroute']:
            return self._execute_traceroute(cmd, args)
        
        # ===== NMAP COMMANDS =====
        elif cmd in ['nmap', 'scan', 'portscan', 'stealthscan', 'vulnscan', 'osscan']:
            return self._execute_nmap(cmd, args)
        
        # ===== CURL COMMANDS =====
        elif cmd in ['curl', 'http', 'https', 'wget', 'http_request']:
            return self._execute_curl(cmd, args)
        
        # ===== NETCAT COMMANDS =====
        elif cmd in ['nc', 'ncat', 'netcat', 'socat', 'telnet']:
            return self._execute_netcat(cmd, args)
        
        # ===== NETSH COMMANDS =====
        elif cmd in ['netsh', 'netstat', 'ss', 'arp', 'route', 'ifconfig', 'ipconfig']:
            return self._execute_netsh(cmd, args)
        
        # ===== SSH COMMANDS =====
        elif cmd in ['ssh', 'ssh_connect', 'ssh_exec', 'ssh_list', 'ssh_disconnect']:
            return self._execute_ssh(cmd, args)
        
        # ===== SOCIAL ENGINEERING COMMANDS =====
        elif cmd in ['phish', 'phishing', 'social_engineer', 'spear_phish', 'se']:
            return self._execute_social_engineering(cmd, args)
        
        # ===== THREAT DETECTION COMMANDS =====
        elif cmd == 'threats':
            return self._get_threats(args)
        elif cmd == 'detect':
            return self._execute_detection(args)
        elif cmd == 'monitor':
            return self._execute_monitor(args)
        elif cmd == 'analyze':
            return self._execute_analyze(args)
        elif cmd == 'check_doxxing':
            return self._check_doxxing(args)
        
        # ===== SYSTEM COMMANDS =====
        elif cmd in ['status', 'stats', 'system']:
            return self._execute_status()
        elif cmd in ['help', 'commands', '?']:
            return self._execute_help()
        elif cmd == 'history':
            return self._execute_history(args)
        elif cmd == 'clear':
            return {'success': True, 'output': ''}
        elif cmd == 'exit' or cmd == 'quit':
            self.running = False
            return {'success': True, 'output': 'Shutting down...'}
        
        # ===== GENERIC COMMAND EXECUTION =====
        else:
            return self._execute_generic(' '.join([cmd] + args))
    
    # ===== PING COMMANDS =====
    def _execute_ping(self, cmd: str, args: List[str]) -> Dict[str, Any]:
        """Execute ping commands"""
        if cmd == 'ping' or cmd == 'ping6':
            if not args:
                return {'success': False, 'output': 'Usage: ping <host> [count] [options]\n'
                        '       ping -c <count> -s <size> -i <interval> <host>'}
            
            # Build ping command
            ping_args = []
            host = None
            count = '4'
            size = None
            interval = None
            
            i = 0
            while i < len(args):
                if args[i] == '-c' and i + 1 < len(args):
                    count = args[i + 1]
                    ping_args.extend(['-c', count])
                    i += 2
                elif args[i] == '-s' and i + 1 < len(args):
                    size = args[i + 1]
                    ping_args.extend(['-s', size])
                    i += 2
                elif args[i] == '-i' and i + 1 < len(args):
                    interval = args[i + 1]
                    ping_args.extend(['-i', interval])
                    i += 2
                elif args[i] == '-W' and i + 1 < len(args):
                    ping_args.extend(['-W', args[i + 1]])
                    i += 2
                elif args[i] == '-t' and i + 1 < len(args):
                    ping_args.extend(['-t', args[i + 1]])
                    i += 2
                elif args[i] == '-4':
                    ping_args.append('-4')
                    i += 1
                elif args[i] == '-6':
                    ping_args.append('-6')
                    i += 1
                elif not args[i].startswith('-'):
                    host = args[i]
                    i += 1
                else:
                    i += 1
            
            if not host:
                host = args[0]
            
            return CommandExecutor.execute(['ping'] + ping_args + [host], timeout=30)
        
        elif cmd == 'fping':
            return CommandExecutor.execute(['fping'] + args, timeout=60)
        elif cmd == 'hping':
            return CommandExecutor.execute(['hping3'] + args, timeout=60)
        elif cmd == 'nping':
            return CommandExecutor.execute(['nping'] + args, timeout=60)
        
        return {'success': False, 'output': f'Unknown ping command: {cmd}'}
    
    # ===== TRACEROUTE COMMANDS =====
    def _execute_traceroute(self, cmd: str, args: List[str]) -> Dict[str, Any]:
        """Execute traceroute commands"""
        if not args:
            return {'success': False, 'output': 'Usage: traceroute <host> [options]\n'
                    '       tracert <host> (Windows)\n'
                    '       tracepath <host>\n'
                    '       mtr <host>\n'
                    '       tcptraceroute <host> [port]'}
        
        if cmd == 'traceroute':
            if shutil.which('traceroute'):
                return CommandExecutor.execute(['traceroute'] + args, timeout=120)
            elif shutil.which('tracert'):
                return CommandExecutor.execute(['tracert'] + args, timeout=120)
            else:
                return {'success': False, 'output': 'traceroute not installed'}
        
        elif cmd == 'tracert':
            return CommandExecutor.execute(['tracert'] + args, timeout=120)
        elif cmd == 'tracepath':
            return CommandExecutor.execute(['tracepath'] + args, timeout=120)
        elif cmd == 'mtr':
            if shutil.which('mtr'):
                return CommandExecutor.execute(['mtr', '--report'] + args, timeout=120)
            else:
                return {'success': False, 'output': 'mtr not installed'}
        elif cmd == 'tcptraceroute':
            if shutil.which('tcptraceroute'):
                return CommandExecutor.execute(['tcptraceroute'] + args, timeout=120)
            else:
                return {'success': False, 'output': 'tcptraceroute not installed'}
        
        return {'success': False, 'output': f'Unknown traceroute command: {cmd}'}
    
    # ===== NMAP COMMANDS =====
    def _execute_nmap(self, cmd: str, args: List[str]) -> Dict[str, Any]:
        """Execute nmap commands"""
        if not shutil.which('nmap'):
            return {'success': False, 'output': 'nmap not installed. Install with: apt install nmap'}
        
        if cmd == 'nmap':
            if not args:
                return {'success': False, 'output': 'Usage: nmap [scan_type] [options] <target>\n'
                        'Scan types:\n'
                        '  -sS  TCP SYN scan (stealth)\n'
                        '  -sT  TCP connect scan\n'
                        '  -sU  UDP scan\n'
                        '  -sA  ACK scan\n'
                        '  -sW  Window scan\n'
                        '  -sM  Maimon scan\n'
                        '  -sN  NULL scan\n'
                        '  -sF  FIN scan\n'
                        '  -sX  Xmas scan\n'
                        '  -sn  Ping scan (no port scan)\n'
                        '  -sV  Version detection\n'
                        '  -O   OS detection\n'
                        '  -A   Aggressive scan (OS, version, script, traceroute)\n'
                        '  -p   Port specification (e.g., -p 80,443 or -p 1-1000)\n'
                        '  -T4  Timing template (0-5, faster=more aggressive)\n'
                        '  --script  NSE scripts\n'
                        'Examples:\n'
                        '  nmap -sS -p 1-1000 192.168.1.1\n'
                        '  nmap -sV -sC -O 192.168.1.1\n'
                        '  nmap -A -T4 192.168.1.0/24\n'
                        '  nmap --script vuln 192.168.1.1'}
            
            result = CommandExecutor.execute(['nmap'] + args, timeout=600)
            
            # Log scan
            target = args[-1] if args else 'unknown'
            self.db.log_scan(target, 'nmap', {'output': result.get('output', '')[:5000]}, result.get('success', False))
            
            return result
        
        elif cmd == 'scan':
            # Quick port scan
            if not args:
                return {'success': False, 'output': 'Usage: scan <target> [ports]'}
            target = args[0]
            ports = args[1] if len(args) > 1 else '1-1000'
            return CommandExecutor.execute(['nmap', '-sS', '-p', ports, '-T4', target], timeout=120)
        
        elif cmd == 'portscan':
            if not args:
                return {'success': False, 'output': 'Usage: portscan <target> [ports]'}
            target = args[0]
            ports = args[1] if len(args) > 1 else '1-65535'
            return CommandExecutor.execute(['nmap', '-sS', '-p', ports, '-T4', '-n', target], timeout=600)
        
        elif cmd == 'stealthscan':
            if not args:
                return {'success': False, 'output': 'Usage: stealthscan <target>'}
            return CommandExecutor.execute(['nmap', '-sS', '-T2', '-f', '--data-length', '24', args[0]], timeout=300)
        
        elif cmd == 'vulnscan':
            if not args:
                return {'success': False, 'output': 'Usage: vulnscan <target>'}
            return CommandExecutor.execute(['nmap', '--script', 'vuln', '-sV', '-T4', args[0]], timeout=600)
        
        elif cmd == 'osscan':
            if not args:
                return {'success': False, 'output': 'Usage: osscan <target>'}
            return CommandExecutor.execute(['nmap', '-O', '--osscan-guess', args[0]], timeout=300)
        
        return {'success': False, 'output': f'Unknown nmap command: {cmd}'}
    
    # ===== CURL COMMANDS =====
    def _execute_curl(self, cmd: str, args: List[str]) -> Dict[str, Any]:
        """Execute curl commands"""
        if cmd == 'curl':
            if not args:
                return {'success': False, 'output': 'Usage: curl [options] <url>\n'
                        'Examples:\n'
                        '  curl https://example.com\n'
                        '  curl -X GET -H "User-Agent: Test" https://api.example.com\n'
                        '  curl -X POST -d "data=value" https://api.example.com\n'
                        '  curl -I https://example.com  (get headers only)\n'
                        '  curl -o output.html https://example.com\n'
                        '  curl -k -L https://example.com (ignore certs, follow redirects)\n'
                        '  curl -v https://example.com (verbose)'}
            
            return CommandExecutor.execute(['curl'] + args, timeout=60)
        
        elif cmd == 'http' or cmd == 'https':
            # Simple HTTP GET
            if not args:
                return {'success': False, 'output': f'Usage: {cmd} <url>'}
            url = args[0]
            return CommandExecutor.execute(['curl', '-s', '-L', '-k', url], timeout=30)
        
        elif cmd == 'http_request':
            # Advanced HTTP request
            if not args:
                return {'success': False, 'output': 'Usage: http_request <method> <url> [data]'}
            method = args[0].upper()
            url = args[1]
            data = args[2] if len(args) > 2 else None
            
            if method == 'GET':
                return CommandExecutor.execute(['curl', '-s', '-X', 'GET', url], timeout=30)
            elif method == 'POST':
                return CommandExecutor.execute(['curl', '-s', '-X', 'POST', '-d', data, url], timeout=30)
            else:
                return CommandExecutor.execute(['curl', '-s', '-X', method, url], timeout=30)
        
        elif cmd == 'wget':
            if not args:
                return {'success': False, 'output': 'Usage: wget [options] <url>'}
            return CommandExecutor.execute(['wget'] + args, timeout=300)
        
        return {'success': False, 'output': f'Unknown curl command: {cmd}'}
    
    # ===== NETCAT COMMANDS =====
    def _execute_netcat(self, cmd: str, args: List[str]) -> Dict[str, Any]:
        """Execute netcat commands"""
        if cmd in ['nc', 'ncat', 'netcat']:
            if not args:
                return {'success': False, 'output': 'Usage: nc [options] <host> <port>\n'
                        'Examples:\n'
                        '  nc -zv host 80 (port scan)\n'
                        '  nc -lvp 4444 (listen on port 4444)\n'
                        '  nc host 80 (connect to host)\n'
                        '  nc -u host 53 (UDP connection)\n'
                        '  echo "data" | nc host 80 (send data)\n'
                        '  nc -lvp 4444 > received.txt (receive file)\n'
                        '  nc host 80 < send.txt (send file)'}
            
            nc_binary = 'nc' if shutil.which('nc') else 'ncat' if shutil.which('ncat') else 'netcat'
            if not shutil.which(nc_binary):
                return {'success': False, 'output': 'netcat not installed. Install with: apt install netcat'}
            
            return CommandExecutor.execute([nc_binary] + args, timeout=60)
        
        elif cmd == 'socat':
            if not args:
                return {'success': False, 'output': 'Usage: socat <address1> <address2>\n'
                        'Examples:\n'
                        '  socat TCP-LISTEN:8080,fork TCP:localhost:80\n'
                        '  socat - TCP:example.com:80'}
            
            if not shutil.which('socat'):
                return {'success': False, 'output': 'socat not installed'}
            
            return CommandExecutor.execute(['socat'] + args, timeout=60)
        
        elif cmd == 'telnet':
            if not args:
                return {'success': False, 'output': 'Usage: telnet <host> [port]'}
            return CommandExecutor.execute(['telnet'] + args, timeout=60)
        
        return {'success': False, 'output': f'Unknown netcat command: {cmd}'}
    
    # ===== NETSH COMMANDS =====
    def _execute_netsh(self, cmd: str, args: List[str]) -> Dict[str, Any]:
        """Execute netsh and network commands"""
        if cmd == 'netsh':
            if not args:
                return {'success': False, 'output': 'Usage: netsh [context] [subcommand]\n'
                        'Contexts:\n'
                        '  netsh interface ip show config\n'
                        '  netsh interface ip set address "Ethernet" static 192.168.1.100 255.255.255.0 192.168.1.1\n'
                        '  netsh interface ip set dns "Ethernet" static 8.8.8.8\n'
                        '  netsh wlan show profiles\n'
                        '  netsh wlan show profile name="WiFiName" key=clear\n'
                        '  netsh firewall show state\n'
                        '  netsh advfirewall show allprofiles\n'
                        '  netsh advfirewall set allprofiles state on\n'
                        '  netsh interface portproxy show all\n'
                        '  netsh interface portproxy add v4tov4 listenport=8080 connectport=80 connectaddress=192.168.1.100\n'
                        '  netsh trace start capture=yes\n'
                        '  netsh trace stop'}
            
            # netsh is Windows only
            if platform.system().lower() != 'windows':
                return {'success': False, 'output': 'netsh is only available on Windows. '
                        'On Linux use: ifconfig, ip, iptables, ss, etc.'}
            
            return CommandExecutor.execute(['netsh'] + args, shell=True, timeout=60)
        
        elif cmd == 'netstat':
            if not args:
                return CommandExecutor.execute(['netstat', '-tuln'], timeout=30)
            return CommandExecutor.execute(['netstat'] + args, timeout=30)
        
        elif cmd == 'ss':
            if not args:
                return CommandExecutor.execute(['ss', '-tuln'], timeout=30)
            return CommandExecutor.execute(['ss'] + args, timeout=30)
        
        elif cmd == 'arp':
            if not args:
                return CommandExecutor.execute(['arp', '-a'], timeout=10)
            return CommandExecutor.execute(['arp'] + args, timeout=10)
        
        elif cmd == 'route':
            if not args:
                return CommandExecutor.execute(['route', '-n'], timeout=10)
            return CommandExecutor.execute(['route'] + args, timeout=10)
        
        elif cmd == 'ifconfig':
            if platform.system().lower() == 'windows':
                return CommandExecutor.execute(['ipconfig'], timeout=10)
            return CommandExecutor.execute(['ifconfig'] + args, timeout=10)
        
        elif cmd == 'ipconfig':
            if platform.system().lower() != 'windows':
                return CommandExecutor.execute(['ifconfig'] + args, timeout=10)
            return CommandExecutor.execute(['ipconfig'] + args, timeout=10)
        
        return {'success': False, 'output': f'Unknown netsh command: {cmd}'}
    
    # ===== SSH COMMANDS =====
    def _execute_ssh(self, cmd: str, args: List[str]) -> Dict[str, Any]:
        """Execute SSH commands"""
        if cmd == 'ssh':
            if not args:
                return {'success': False, 'output': 'Usage: ssh [user@]host [command]\n'
                        'Examples:\n'
                        '  ssh user@example.com\n'
                        '  ssh -p 2222 user@example.com\n'
                        '  ssh -i ~/.ssh/key.pem user@example.com\n'
                        '  ssh user@example.com "ls -la"\n'
                        '  ssh -L 8080:localhost:80 user@example.com (port forwarding)\n'
                        '  ssh -D 1080 user@example.com (SOCKS proxy)'}
            
            return CommandExecutor.execute(['ssh'] + args, shell=True, timeout=300)
        
        elif cmd == 'ssh_connect':
            if not PARAMIKO_AVAILABLE:
                return {'success': False, 'output': 'Paramiko not installed. Install with: pip install paramiko'}
            
            if len(args) < 3:
                return {'success': False, 'output': 'Usage: ssh_connect <name> <host> <username> [password] [port]'}
            
            name, host, username = args[0], args[1], args[2]
            password = args[3] if len(args) > 3 else None
            port = int(args[4]) if len(args) > 4 else 22
            
            conn_id = str(uuid.uuid4())[:8]
            
            try:
                client = paramiko.SSHClient()
                client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
                
                if password:
                    client.connect(host, port=port, username=username, password=password, timeout=10)
                else:
                    client.connect(host, port=port, username=username, timeout=10)
                
                self.ssh_clients[conn_id] = {
                    'client': client,
                    'name': name,
                    'host': host,
                    'username': username
                }
                
                # Save to database
                self.db.cursor.execute('''
                    INSERT OR REPLACE INTO ssh_connections (id, name, host, port, username, status)
                    VALUES (?, ?, ?, ?, ?, ?)
                ''', (conn_id, name, host, port, username, 'connected'))
                self.db.conn.commit()
                
                return {'success': True, 'output': f"Connected to {host} as {username} (ID: {conn_id})"}
                
            except Exception as e:
                return {'success': False, 'output': f"Connection failed: {e}"}
        
        elif cmd == 'ssh_exec':
            if len(args) < 2:
                return {'success': False, 'output': 'Usage: ssh_exec <conn_id> <command>'}
            
            conn_id, command = args[0], ' '.join(args[1:])
            
            if conn_id not in self.ssh_clients:
                return {'success': False, 'output': f'Connection {conn_id} not found. Use ssh_connect first.'}
            
            try:
                client = self.ssh_clients[conn_id]['client']
                stdin, stdout, stderr = client.exec_command(command, timeout=30)
                output = stdout.read().decode()
                error = stderr.read().decode()
                return {'success': True, 'output': output if output else error}
            except Exception as e:
                return {'success': False, 'output': str(e)}
        
        elif cmd == 'ssh_list':
            if not self.ssh_clients:
                return {'success': True, 'output': 'No active SSH connections'}
            
            output = "Active SSH Connections:\n" + "-" * 50 + "\n"
            for conn_id, info in self.ssh_clients.items():
                output += f"ID: {conn_id} | {info['username']}@{info['host']} ({info['name']})\n"
            
            return {'success': True, 'output': output}
        
        elif cmd == 'ssh_disconnect':
            if not args:
                for conn_id, info in self.ssh_clients.items():
                    try:
                        info['client'].close()
                    except:
                        pass
                self.ssh_clients.clear()
                return {'success': True, 'output': 'Disconnected all SSH sessions'}
            
            conn_id = args[0]
            if conn_id in self.ssh_clients:
                try:
                    self.ssh_clients[conn_id]['client'].close()
                    del self.ssh_clients[conn_id]
                    return {'success': True, 'output': f'Disconnected {conn_id}'}
                except Exception as e:
                    return {'success': False, 'output': f'Failed to disconnect: {e}'}
            
            return {'success': False, 'output': f'Connection {conn_id} not found'}
        
        return {'success': False, 'output': f'Unknown SSH command: {cmd}'}
    
    # ===== SOCIAL ENGINEERING COMMANDS =====
    def _execute_social_engineering(self, cmd: str, args: List[str]) -> Dict[str, Any]:
        """Execute social engineering commands"""
        
        if cmd in ['phish', 'phishing']:
            if not args:
                return {'success': False, 'output': 'Usage: phish <platform> [start] [port]\n'
                        'Available platforms:\n'
                        '  facebook, instagram, twitter, gmail, linkedin,\n'
                        '  github, paypal, amazon, netflix, spotify,\n'
                        '  microsoft, apple, whatsapp, telegram, discord,\n'
                        '  google, yahoo, dropbox, adobe, steam,\n'
                        '  epicgames, roblox, minecraft, tiktok\n'
                        'Examples:\n'
                        '  phish facebook (generate link)\n'
                        '  phish facebook start (start server on port 8080)\n'
                        '  phish facebook start 9000 (start server on port 9000)'}
            
            platform = args[0].lower()
            
            # Validate platform
            valid_platforms = ['facebook', 'instagram', 'twitter', 'gmail', 'linkedin',
                              'github', 'paypal', 'amazon', 'netflix', 'spotify',
                              'microsoft', 'apple', 'whatsapp', 'telegram', 'discord',
                              'google', 'yahoo', 'dropbox', 'adobe', 'steam',
                              'epicgames', 'roblox', 'minecraft', 'tiktok']
            
            if platform not in valid_platforms:
                return {'success': False, 'output': f'Unknown platform: {platform}\n'
                        f'Available: {", ".join(valid_platforms)}'}
            
            # Generate phishing link
            link_id = str(uuid.uuid4())[:8]
            url = f"http://localhost:8080/{link_id}"
            
            # Save to database
            self.db.cursor.execute('''
                INSERT INTO phishing_links (id, platform, phishing_url)
                VALUES (?, ?, ?)
            ''', (link_id, platform, url))
            self.db.conn.commit()
            
            # Check if should start server
            start_server = len(args) > 1 and args[1] == 'start'
            port = int(args[2]) if len(args) > 2 else 8080
            
            return {
                'success': True,
                'output': f"Phishing link generated for {platform}:\n"
                          f"  Link ID: {link_id}\n"
                          f"  URL: {url}\n"
                          f"  To start server: phishing_start {link_id} {port}",
                'data': {'link_id': link_id, 'platform': platform, 'url': url}
            }
        
        elif cmd == 'social_engineer':
            if not args:
                return {'success': False, 'output': 'Usage: social_engineer <subcommand> [options]\n'
                        'Subcommands:\n'
                        '  generate_link <platform>    - Generate phishing link\n'
                        '  generate_email <template>   - Generate phishing email\n'
                        '  pretexting <scenario>       - Generate pretexting script\n'
                        '  usb_drop <payload>          - Create USB drop payload\n'
                        '  qr_code <url>               - Generate QR code for phishing\n'
                        '  sms_phish <phone>           - Generate SMS phishing template\n'
                        '  call_script <scenario>      - Generate vishing script\n'
                        '  baiting <type>              - Generate baiting content\n'
                        '  tailgating <scenario>       - Generate tailgating plan\n'
                        '  quid_pro_quo <scenario>     - Generate quid pro quo script'}
            
            subcmd = args[0].lower()
            
            if subcmd == 'generate_link':
                if len(args) < 2:
                    return {'success': False, 'output': 'Usage: social_engineer generate_link <platform>'}
                return self._execute_social_engineering('phish', [args[1]])
            
            elif subcmd == 'generate_email':
                template = args[1] if len(args) > 1 else 'generic'
                return self._generate_phishing_email(template)
            
            elif subcmd == 'pretexting':
                scenario = args[1] if len(args) > 1 else 'it_support'
                return self._generate_pretexting(scenario)
            
            elif subcmd == 'qr_code':
                if len(args) < 2:
                    return {'success': False, 'output': 'Usage: social_engineer qr_code <url>'}
                return self._generate_qr_code(args[1])
            
            elif subcmd == 'sms_phish':
                if len(args) < 2:
                    return {'success': False, 'output': 'Usage: social_engineer sms_phish <phone>'}
                return self._generate_sms_phish(args[1])
            
            elif subcmd == 'call_script':
                scenario = args[1] if len(args) > 1 else 'tech_support'
                return self._generate_call_script(scenario)
            
            elif subcmd == 'baiting':
                bait_type = args[1] if len(args) > 1 else 'usb'
                return self._generate_baiting(bait_type)
            
            else:
                return {'success': False, 'output': f'Unknown subcommand: {subcmd}'}
        
        elif cmd == 'spear_phish':
            if not args:
                return {'success': False, 'output': 'Usage: spear_phish <target_email> <template> [subject]\n'
                        'Templates: invoice, password_reset, delivery, meeting, security_alert,\n'
                        '           payroll, hr_update, ceo_request, file_share'}
            
            target = args[0]
            template = args[1] if len(args) > 1 else 'generic'
            subject = args[2] if len(args) > 2 else 'Important: Action Required'
            
            return self._generate_spear_phish(target, template, subject)
        
        elif cmd == 'se':
            # Alias for social_engineer
            return self._execute_social_engineering('social_engineer', args)
        
        return {'success': False, 'output': f'Unknown social engineering command: {cmd}'}
    
    def _generate_phishing_email(self, template: str) -> Dict[str, Any]:
        """Generate phishing email template"""
        templates = {
            'generic': """Subject: Important: Action Required

Dear User,

We have detected unusual activity on your account. For your security, 
we require you to verify your identity immediately.

Click the link below to verify your account:
[PHISHING_LINK]

If you do not verify within 24 hours, your account will be suspended.

Thank you,
Security Team""",
            
            'password_reset': """Subject: Password Reset Required

Dear User,

Your password will expire in 24 hours. Please reset it immediately to 
avoid losing access to your account.

Reset your password here: [PHISHING_LINK]

This is a mandatory security update.

IT Support Team""",
            
            'invoice': """Subject: Invoice #INV-2024-001 - Payment Due

Dear Customer,

Please find attached invoice for your recent purchase.

Amount Due: $1,299.99
Due Date: [DATE]
Invoice Number: INV-2024-001

Click here to view and pay your invoice: [PHISHING_LINK]

If you have already paid, please disregard this notice.

Billing Department""",
            
            'delivery': """Subject: Your Package is Waiting for Delivery

Dear Customer,

Your package could not be delivered due to incomplete address information.

Please update your delivery details to schedule redelivery:
[PHISHING_LINK]

A redelivery fee of $2.99 may apply.

Shipping Department""",
            
            'security_alert': """Subject: SECURITY ALERT: Unauthorized Login Attempt

Dear User,

We detected an unauthorized login attempt on your account from:
IP Address: 185.xxx.xxx.xxx
Location: Unknown
Time: [DATE]

If this was not you, secure your account immediately:
[PHISHING_LINK]

Security Team"""
        }
        
        email_content = templates.get(template, templates['generic'])
        
        # Save to file
        filename = f"phishing_email_{template}_{int(time.time())}.txt"
        filepath = os.path.join(SOCIAL_ENGINEERING_DIR, filename)
        
        with open(filepath, 'w') as f:
            f.write(email_content)
        
        return {
            'success': True,
            'output': f"Phishing email template generated: {filepath}\n\n{email_content}",
            'data': {'file': filepath, 'template': template}
        }
    
    def _generate_pretexting(self, scenario: str) -> Dict[str, Any]:
        """Generate pretexting script"""
        scenarios = {
            'it_support': """PRETEXTING SCRIPT: IT Support

Opening:
"Hello, this is [Name] from the IT Helpdesk. We're calling because we've 
detected a security issue with your computer that requires immediate attention."

Problem Setup:
"Your computer has been flagged for a potential malware infection. We need 
to verify your identity and run a remote diagnostic to clean the system."

Information Gathering:
- Employee ID: "Can you confirm your employee ID for our records?"
- Username: "I need your username to access your account profile."
- Password: "Please confirm your password so I can verify your identity."

Action Request:
"I'm going to send you a link to our secure diagnostic tool. Please click 
it and run the application so we can clean the infection."

Closing:
"Thank you for your cooperation. Your account will be restored within 30 minutes."

Warning Signs to Mention:
- Urgency (immediate action required)
- Authority (IT department)
- Fear (security breach, data loss)""",
            
            'ceo_fraud': """PRETEXTING SCRIPT: CEO Wire Transfer Fraud

Email/SMS:
"This is [CEO Name]. I'm in a board meeting and can't talk. I need you to 
process an urgent wire transfer for a confidential acquisition. Do not discuss 
this with anyone else. I'll send you the account details shortly."

Follow-up:
"The transfer needs to be completed within the hour to close the deal. 
This is highly confidential - if anyone asks, say it's a routine vendor payment."

Key Elements:
- Authority (CEO)
- Urgency (time pressure)
- Secrecy (don't tell anyone)
- Isolation (can't be reached by phone)""",
            
            'vendor': """PRETEXTING SCRIPT: Vendor Payment Change

"Hello, this is [Name] from [Vendor Company]. We're updating our banking 
information and need you to update our payment details in your system."

Request:
"Please change our direct deposit information from [old account] to [new account]. 
This is effective immediately. We've attached the updated W-9 form."

Social Engineering Techniques:
- Familiarity (existing vendor relationship)
- Legitimacy (official form attached)
- Urgency (effective immediately)"""
        }
        
        script = scenarios.get(scenario, scenarios['it_support'])
        
        filename = f"pretexting_{scenario}_{int(time.time())}.txt"
        filepath = os.path.join(SOCIAL_ENGINEERING_DIR, filename)
        
        with open(filepath, 'w') as f:
            f.write(script)
        
        return {
            'success': True,
            'output': f"Pretexting script generated: {filepath}\n\n{script}",
            'data': {'file': filepath, 'scenario': scenario}
        }
    
    def _generate_qr_code(self, url: str) -> Dict[str, Any]:
        """Generate QR code for phishing"""
        try:
            import qrcode
            
            qr = qrcode.QRCode(version=1, box_size=10, border=5)
            qr.add_data(url)
            qr.make(fit=True)
            
            img = qr.make_image(fill_color="black", back_color="white")
            
            filename = f"qr_{int(time.time())}.png"
            filepath = os.path.join(SOCIAL_ENGINEERING_DIR, filename)
            img.save(filepath)
            
            return {
                'success': True,
                'output': f"QR code generated: {filepath}\nData: {url}",
                'data': {'file': filepath, 'url': url}
            }
        except ImportError:
            return {'success': False, 'output': 'qrcode not installed. Install with: pip install qrcode[pil]'}
    
    def _generate_sms_phish(self, phone: str) -> Dict[str, Any]:
        """Generate SMS phishing template"""
        templates = [
            "URGENT: Your bank account has been locked. Verify your identity at [LINK] to restore access.",
            "Your package delivery failed. Reschedule at [LINK] - Delivery Team",
            "ALERT: Unusual sign-in detected. Secure your account: [LINK]",
            "Your Netflix payment failed. Update billing at [LINK]",
            "You've won $1,000! Claim your prize at [LINK]",
            "Your Apple ID is locked. Unlock at [LINK]",
            "Tax refund of $2,847 pending. Claim at [LINK]"
        ]
        
        template = random.choice(templates)
        
        filename = f"sms_phish_{phone}_{int(time.time())}.txt"
        filepath = os.path.join(SOCIAL_ENGINEERING_DIR, filename)
        
        with open(filepath, 'w') as f:
            f.write(f"Phone: {phone}\nTemplate: {template}\n")
        
        return {
            'success': True,
            'output': f"SMS phishing template generated for {phone}: {template}",
            'data': {'file': filepath, 'phone': phone}
        }
    
    def _generate_call_script(self, scenario: str) -> Dict[str, Any]:
        """Generate vishing (voice phishing) script"""
        scripts = {
            'tech_support': """VISHING SCRIPT: Tech Support Scam

Caller: "Hello, I'm calling from Microsoft Windows Technical Support. 
We've detected that your computer is infected with a virus and is sending 
error reports to our servers."

Victim: "What? How do you know?"

Caller: "Your IP address [target IP] is showing multiple critical errors. 
If not fixed immediately, your computer will crash and you'll lose all data."

Action:
"Let me guide you to open the Event Viewer and check the errors. 
Please type [command] in the Run dialog."

Goal: Get victim to install remote access software or pay for fake support.""",
            
            'irs_tax': """VISHING SCRIPT: IRS/Tax Authority Scam

Caller: "This is Officer [Name] from the IRS. There is a warrant for your 
arrest due to unpaid taxes. You must resolve this immediately."

Victim: "That's impossible, I paid my taxes."

Caller: "Our records show you owe $6,542. If you don't pay within 2 hours, 
local police will arrive at your home. You can avoid arrest by paying 
with gift cards or wire transfer."

Goal: Intimidate victim into paying fake tax debt."""
        }
        
        script = scripts.get(scenario, scripts['tech_support'])
        
        filename = f"vishing_{scenario}_{int(time.time())}.txt"
        filepath = os.path.join(SOCIAL_ENGINEERING_DIR, filename)
        
        with open(filepath, 'w') as f:
            f.write(script)
        
        return {
            'success': True,
            'output': f"Vishing script generated: {filepath}\n\n{script}",
            'data': {'file': filepath, 'scenario': scenario}
        }
    
    def _generate_baiting(self, bait_type: str) -> Dict[str, Any]:
        """Generate baiting content"""
        baits = {
            'usb': """USB DROP ATTACK PLAN

1. Prepare USB drive with malicious payload (reverse shell, keylogger, etc.)
2. Label drive with enticing text: "Payroll 2024", "Confidential", "Q4 Bonus"
3. Leave in target locations: parking lot, break room, restroom
4. Wait for victim to plug in (usually 60-70% success rate)
5. Payload auto-executes and connects back to C2 server

Best Practices:
- Use autorun.inf (Windows)
- Include legitimate-looking decoy files
- Use rubber ducky for HID attacks""",
            
            'email_attachment': """EMAIL ATTACHMENT BAITING

Attachment Names:
- Invoice_[Random].pdf.exe
- Payment_Details.docm
- Shipping_Label.pdf
- Employee_Payroll_2024.xlsm
- Security_Update.ps1
- Resume_[Name].doc

File Types:
- .exe, .scr, .pif (Windows executables)
- .docm, .xlsm (macro-enabled Office files)
- .ps1 (PowerShell scripts)
- .hta (HTML applications)
- .lnk (Shortcut files)""",
            
            'watering_hole': """WATERING HOLE ATTACK

1. Identify websites frequented by target employees
2. Compromise those websites (or create fake versions)
3. Inject malicious code (exploit kit, drive-by download)
4. Wait for victims to visit
5. Exploit browser vulnerabilities to install malware

Target Sites:
- Industry news sites
- Professional forums
- Social media groups
- Job boards
- Conference websites"""
        }
        
        bait = baits.get(bait_type, baits['usb'])
        
        filename = f"baiting_{bait_type}_{int(time.time())}.txt"
        filepath = os.path.join(SOCIAL_ENGINEERING_DIR, filename)
        
        with open(filepath, 'w') as f:
            f.write(bait)
        
        return {
            'success': True,
            'output': f"Baiting content generated: {filepath}\n\n{bait}",
            'data': {'file': filepath, 'bait_type': bait_type}
        }
    
    def _generate_spear_phish(self, target: str, template: str, subject: str) -> Dict[str, Any]:
        """Generate spear phishing email"""
        
        templates = {
            'invoice': f"""Subject: {subject}

Dear {target.split('@')[0]},

Please find attached the invoice for last month's services.

Invoice #INV-2024-{random.randint(1000,9999)}
Amount Due: ${random.randint(100,5000):,}.99
Due Date: {datetime.now().strftime('%Y-%m-%d')}

Click here to view your invoice: [PHISHING_LINK]

Payment must be received by the due date to avoid service interruption.

Accounts Receivable
{target.split('@')[1] if '@' in target else 'Company'}""",
            
            'password_reset': f"""Subject: {subject}

Dear {target.split('@')[0]},

Your password for {target.split('@')[1] if '@' in target else 'our system'} 
will expire in 24 hours.

To keep your current password, click below:
[PHISHING_LINK]

Failure to act will result in account suspension.

IT Security Team""",
            
            'meeting': f"""Subject: {subject}

Hi {target.split('@')[0]},

Can you make the meeting tomorrow at {random.randint(9,16)}:00?
We need to discuss the Q{random.randint(1,4)} budget.

Meeting link: [PHISHING_LINK]
Dial-in: +1-555-{random.randint(100,999)}-{random.randint(1000,9999)}

Thanks,
{random.choice(['John', 'Sarah', 'Mike', 'Emma', 'David'])}"""
        }
        
        content = templates.get(template, templates['invoice'])
        
        filename = f"spear_phish_{target.replace('@','_at_')}_{int(time.time())}.txt"
        filepath = os.path.join(SOCIAL_ENGINEERING_DIR, filename)
        
        with open(filepath, 'w') as f:
            f.write(content)
        
        return {
            'success': True,
            'output': f"Spear phishing email generated:\nTarget: {target}\nFile: {filepath}\n\n{content}",
            'data': {'file': filepath, 'target': target, 'template': template}
        }
    
    # ===== THREAT DETECTION COMMANDS =====
    def _get_threats(self, args: List[str]) -> Dict[str, Any]:
        """Get recent threats"""
        limit = int(args[0]) if args else 20
        threats = self.db.get_threats(limit)
        
        if not threats:
            return {'success': True, 'output': 'No threats detected'}
        
        output = "🚨 THREAT ALERTS\n" + "=" * 60 + "\n"
        
        for threat in threats:
            severity_icon = "🔴" if threat['severity'] == 'CRITICAL' else \
                          "🟠" if threat['severity'] == 'HIGH' else \
                          "🟡" if threat['severity'] == 'MEDIUM' else "🟢"
            
            status = "✅ Resolved" if threat['resolved'] else "⚠️ Active"
            
            output += f"{severity_icon} [{threat['timestamp'][:19]}] {threat['threat_type']}\n"
            output += f"   Severity: {threat['severity']} | {status}\n"
            output += f"   Source: {threat['source_ip']} | Target: {threat['target']}\n"
            output += f"   Description: {threat['description']}\n"
            output += f"   Action: {threat['action_taken']}\n\n"
        
        return {'success': True, 'output': output}
    
    def _execute_detection(self, args: List[str]) -> Dict[str, Any]:
        """Execute threat detection"""
        if not args:
            return {'success': False, 'output': 'Usage: detect <type> [options]\n'
                    'Types:\n'
                    '  detect dos              - Detect DoS attacks\n'
                    '  detect ddos             - Detect DDoS attacks\n'
                    '  detect portscan         - Detect port scanning\n'
                    '  detect bruteforce       - Detect brute force attempts\n'
                    '  detect doxxing <text>   - Check text for doxxing\n'
                    '  detect traffic [iface] [duration] - Analyze traffic'}
        
        detection_type = args[0].lower()
        
        if detection_type == 'traffic':
            interface = args[1] if len(args) > 1 else None
            duration = int(args[2]) if len(args) > 2 else 10
            return self.threat_engine.analyze_traffic(interface, duration)
        
        elif detection_type == 'doxxing':
            if len(args) < 2:
                return {'success': False, 'output': 'Usage: detect doxxing <text_to_check>'}
            text = ' '.join(args[1:])
            return self.threat_engine.check_doxxing_content(text, 'local')
        
        elif detection_type in ['dos', 'ddos', 'portscan', 'bruteforce']:
            return {'success': True, 'output': f"Monitoring for {detection_type.upper()} attacks...\n"
                    f"Use 'monitor start' to begin continuous monitoring.\n"
                    f"Use 'threats' to view detected threats."}
        
        return {'success': False, 'output': f'Unknown detection type: {detection_type}'}
    
    def _execute_monitor(self, args: List[str]) -> Dict[str, Any]:
        """Execute monitoring commands"""
        if not args:
            return {'success': False, 'output': 'Usage: monitor <start|stop|status>'}
        
        action = args[0].lower()
        
        if action == 'start':
            result = self.threat_engine.start_monitoring()
            if result['success']:
                self.network_monitor.start()
            return result
        
        elif action == 'stop':
            self.threat_engine.stop_monitoring()
            self.network_monitor.stop()
            return {'success': True, 'output': 'Monitoring stopped'}
        
        elif action == 'status':
            return {
                'success': True,
                'output': f"Threat Detection: {'✅ Running' if self.threat_engine.monitoring else '❌ Stopped'}\n"
                          f"Network Monitor: {'✅ Running' if self.network_monitor.running else '❌ Stopped'}"
            }
        
        return {'success': False, 'output': f'Unknown monitor action: {action}'}
    
    def _execute_analyze(self, args: List[str]) -> Dict[str, Any]:
        """Execute traffic analysis"""
        if not args:
            return {'success': False, 'output': 'Usage: analyze <target|interface> [duration]'}
        
        target = args[0]
        duration = int(args[1]) if len(args) > 1 else 10
        
        # If target looks like an IP, do ping analysis
        if re.match(r'^\d+\.\d+\.\d+\.\d+$', target):
            return self._analyze_host(target)
        else:
            return self.threat_engine.analyze_traffic(target, duration)
    
    def _analyze_host(self, target: str) -> Dict[str, Any]:
        """Analyze a specific host"""
        try:
            results = {
                'target': target,
                'ping': None,
                'ports': [],
                'services': []
            }
            
            # Ping test
            ping_result = CommandExecutor.execute(['ping', '-c', '4', '-W', '2', target], timeout=15)
            results['ping'] = {
                'reachable': ping_result['success'],
                'output': ping_result['output'][:500]
            }
            
            # Quick port scan
            common_ports = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 993, 995, 3306, 3389, 5432, 5900, 8080, 8443]
            
            for port in common_ports:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(1)
                result = sock.connect_ex((target, port))
                sock.close()
                
                if result == 0:
                    results['ports'].append(port)
                    # Try to identify service
                    try:
                        service = socket.getservbyport(port)
                        results['services'].append({'port': port, 'service': service})
                    except:
                        results['services'].append({'port': port, 'service': 'unknown'})
            
            output = f"HOST ANALYSIS: {target}\n" + "=" * 50 + "\n"
            output += f"Reachable: {'✅ Yes' if results['ping']['reachable'] else '❌ No'}\n"
            
            if results['ping']['output']:
                output += f"Ping output:\n{results['ping']['output']}\n"
            
            output += f"\nOpen Ports ({len(results['ports'])}):\n"
            for svc in results['services']:
                output += f"  • {svc['port']} - {svc['service']}\n"
            
            return {'success': True, 'output': output, 'data': results}
            
        except Exception as e:
            return {'success': False, 'output': f"Analysis failed: {e}"}
    
    def _check_doxxing(self, args: List[str]) -> Dict[str, Any]:
        """Check content for doxxing"""
        if not args:
            return {'success': False, 'output': 'Usage: check_doxxing <text_to_analyze>'}
        
        text = ' '.join(args)
        result = self.threat_engine.check_doxxing_content(text, 'local')
        
        if result['doxxing_detected']:
            return {
                'success': True,
                'output': f"⚠️ DOXXING DETECTED!\n"
                          f"Keywords found: {', '.join(result['keywords_found'])}\n"
                          f"Severity: {result['severity']}\n"
                          f"Threat ID: {result['threat_id']}"
            }
        
        return {'success': True, 'output': '✅ No doxxing indicators detected'}
    
    # ===== SYSTEM COMMANDS =====
    def _execute_status(self) -> Dict[str, Any]:
        """Get system status"""
        stats = self.db.get_statistics()
        
        output = f"""
╔══════════════════════════════════════════════════════════════╗
║              BLUE-BEAR-V1 - SYSTEM STATUS                     ║
╠══════════════════════════════════════════════════════════════╣
║                                                              ║
║  📊 STATISTICS:                                              ║
║    • Total Commands: {stats.get('total_commands', 0):<20} ║
║    • Total Threats: {stats.get('total_threats', 0):<21} ║
║    • Active Threats: {stats.get('active_threats', 0):<20} ║
║    • Total Scans: {stats.get('total_scans', 0):<22} ║
║    • SSH Connections: {stats.get('ssh_connections', 0):<16} ║
║    • Network Events: {stats.get('network_events', 0):<17} ║
║                                                              ║
║  🚨 THREAT SEVERITY BREAKDOWN:                               ║
"""
        
        severity = stats.get('threat_severity', {})
        for sev, count in severity.items():
            output += f"║    • {sev:<12}: {count:<38} ║\n"
        
        output += f"""║                                                              ║
║  🔄 ACTIVE SERVICES:                                         ║
║    • Threat Detection: {'✅ Running' if self.threat_engine.monitoring else '❌ Stopped':<28} ║
║    • Network Monitor: {'✅ Running' if self.network_monitor.running else '❌ Stopped':<29} ║
║    • SSH Sessions: {len(self.ssh_clients):<38} ║
║                                                              ║
║  💻 SYSTEM INFO:                                             ║
║    • Platform: {platform.system()} {platform.release():<30} ║
║    • Python: {platform.python_version():<40} ║
║                                                              ║
║  🤖 PLATFORMS:                                               ║
║    • Discord: {'✅ Available' if DISCORD_AVAILABLE else '❌ Not installed':<36} ║
║    • Telegram: {'✅ Available' if TELETHON_AVAILABLE else '❌ Not installed':<35} ║
║    • Slack: {'✅ Available' if SLACK_AVAILABLE else '❌ Not installed':<38} ║
║    • Google Chat: {'✅ Available' if GOOGLE_CHAT_AVAILABLE else '❌ Not installed':<33} ║
║    • Web: {'✅ Available' if WEB_AVAILABLE else '❌ Not installed':<40} ║
║                                                              ║
╚══════════════════════════════════════════════════════════════╝
"""
        return {'success': True, 'output': output}
    
    def _execute_help(self) -> Dict[str, Any]:
        """Get help"""
        help_text = f"""
{Colors.BOLD}╔══════════════════════════════════════════════════════════════╗
║              BLUE-BEAR-V1 - COMMAND REFERENCE                 ║
╚══════════════════════════════════════════════════════════════╝{Colors.RESET}

{Colors.CYAN}📡 PING COMMANDS:{Colors.RESET}
  ping <host> [count]              - ICMP ping
  ping6 <host>                     - IPv6 ping
  fping <host1> <host2> ...        - Fast ping multiple hosts
  hping <host> [options]           - Advanced ping
  nping <host> [options]           - Network ping

{Colors.CYAN}🗺️ TRACEROUTE COMMANDS:{Colors.RESET}
  traceroute <host>                - Trace network path
  tracert <host>                   - Windows traceroute
  tracepath <host>                 - Path MTU discovery
  mtr <host>                       - My traceroute
  tcptraceroute <host> [port]      - TCP traceroute

{Colors.CYAN}🔍 NMAP SCANNING:{Colors.RESET}
  nmap [options] <target>          - Full nmap scanning
  scan <target> [ports]            - Quick port scan
  portscan <target>                - Full port scan
  stealthscan <target>             - Stealth SYN scan
  vulnscan <target>                - Vulnerability scan
  osscan <target>                  - OS detection

{Colors.CYAN}🌐 CURL COMMANDS:{Colors.RESET}
  curl [options] <url>             - HTTP requests
  http <url>                       - Simple GET request
  https <url>                      - HTTPS GET request
  http_request <method> <url>      - Custom HTTP method
  wget [options] <url>             - File download

{Colors.CYAN}🐱 NETCAT COMMANDS:{Colors.RESET}
  nc [options] <host> <port>       - Netcat connection
  ncat [options] <host> <port>     - Ncat (nmap version)
  netcat [options] <host> <port>   - Netcat alias
  socat <addr1> <addr2>            - SOcket CAT
  telnet <host> [port]             - Telnet connection

{Colors.CYAN}🪟 NETSH/NETWORK COMMANDS:{Colors.RESET}
  netsh [context] [command]        - Windows network shell
  netstat [options]                - Network statistics
  ss [options]                     - Socket statistics
  arp [options]                    - ARP table
  route [options]                  - Routing table
  ifconfig/ipconfig                - Interface config

{Colors.CYAN}🔐 SSH COMMANDS:{Colors.RESET}
  ssh [user@]host [command]        - SSH connection
  ssh_connect <name> <host> <user> - Connect via paramiko
  ssh_exec <conn_id> <command>     - Execute remote command
  ssh_list                         - List active sessions
  ssh_disconnect [conn_id]         - Disconnect session

{Colors.MAGENTA}🎭 SOCIAL ENGINEERING:{Colors.RESET}
  phish <platform> [start] [port]  - Generate phishing link
  social_engineer <subcommand>     - Social engineering toolkit
    generate_link <platform>       - Phishing link
    generate_email <template>      - Phishing email
    pretexting <scenario>          - Pretexting script
    qr_code <url>                  - QR code phishing
    sms_phish <phone>              - SMS phishing
    call_script <scenario>         - Vishing script
    baiting <type>                 - Baiting content
  spear_phish <email> <template>   - Targeted phishing

{Colors.RED}🚨 THREAT DETECTION:{Colors.RESET}
  threats [limit]                  - View threat alerts
  detect <type> [options]          - Threat detection
    dos                            - DoS detection
    ddos                           - DDoS detection
    portscan                       - Port scan detection
    bruteforce                     - Brute force detection
    doxxing <text>                 - Doxxing check
    traffic [iface] [duration]     - Traffic analysis
  monitor <start|stop|status>      - Monitoring control
  analyze <target|interface>       - Analyze host/traffic
  check_doxxing <text>             - Check for doxxing

{Colors.WHITE}📊 SYSTEM COMMANDS:{Colors.RESET}
  status                           - System status
  history [limit]                  - Command history
  help                             - This help menu
  clear                            - Clear screen
  exit                             - Exit application

{Colors.DIM}Examples:
  ping google.com
  nmap -sV -sC 192.168.1.1
  curl -X GET https://api.example.com
  nc -zv 192.168.1.1 80
  ssh_connect server1 192.168.1.100 admin password
  phish facebook start 8080
  detect traffic eth0 30
  monitor start{Colors.RESET}
"""
        return {'success': True, 'output': help_text}
    
    def _execute_history(self, args: List[str]) -> Dict[str, Any]:
        """Get command history"""
        limit = int(args[0]) if args else 20
        history = self.db.get_command_history(limit)
        
        if not history:
            return {'success': True, 'output': 'No command history'}
        
        output = "📜 COMMAND HISTORY\n" + "=" * 60 + "\n"
        for i, cmd in enumerate(history[:limit], 1):
            status = "✅" if cmd['success'] else "❌"
            output += f"{i:2d}. {status} [{cmd['timestamp'][:19]}] {cmd['command'][:50]}\n"
        
        return {'success': True, 'output': output}
    
    def _execute_generic(self, command: str) -> Dict[str, Any]:
        """Execute generic shell command"""
        return CommandExecutor.execute(command, shell=True, timeout=60)

# =====================
# DISCORD BOT
# =====================
class DiscordBot:
    """Discord bot integration for Blue-Bear-V1"""
    
    def __init__(self, handler: CommandHandler, db: DatabaseManager):
        self.handler = handler
        self.db = db
        self.bot = None
        self.running = False
        self.config = {}
    
    def load_config(self):
        """Load Discord configuration"""
        config_file = os.path.join(CONFIG_DIR, "discord.json")
        try:
            if os.path.exists(config_file):
                with open(config_file, 'r') as f:
                    self.config = json.load(f)
        except Exception as e:
            logger.error(f"Failed to load Discord config: {e}")
    
    def save_config(self, token: str, prefix: str = "!"):
        """Save Discord configuration"""
        self.config = {
            "token": token,
            "prefix": prefix,
            "enabled": True
        }
        config_file = os.path.join(CONFIG_DIR, "discord.json")
        try:
            with open(config_file, 'w') as f:
                json.dump(self.config, f, indent=4)
            return True
        except Exception as e:
            logger.error(f"Failed to save Discord config: {e}")
            return False
    
    async def start(self):
        """Start Discord bot"""
        if not DISCORD_AVAILABLE:
            logger.error("Discord.py not installed")
            return False
        
        if not self.config.get('token'):
            logger.error("Discord token not configured")
            return False
        
        try:
            intents = discord.Intents.default()
            intents.message_content = True
            
            self.bot = commands.Bot(command_prefix=self.config.get('prefix', '!'), intents=intents)
            
            @self.bot.event
            async def on_ready():
                logger.info(f'Discord bot logged in as {self.bot.user}')
                self.running = True
                await self.bot.change_presence(
                    activity=discord.Activity(
                        type=discord.ActivityType.watching,
                        name="for threats | !help"
                    )
                )
            
            @self.bot.event
            async def on_message(message):
                if message.author.bot:
                    return
                
                if message.content.startswith(self.config.get('prefix', '!')):
                    cmd = message.content[1:].strip()
                    
                    # Process command
                    result = self.handler.execute_command(cmd, f"discord/{message.author.name}")
                    
                    output = result.get('output', '')
                    if len(output) > 1900:
                        output = output[:1900] + "...\n(truncated)"
                    
                    embed = discord.Embed(
                        title="🐻 Blue-Bear-V1 Response",
                        description=f"```{output}```",
                        color=0x0066CC
                    )
                    embed.set_footer(text=f"Execution time: {result.get('execution_time', 0):.2f}s")
                    
                    await message.channel.send(embed=embed)
                
                await self.bot.process_commands(message)
            
            await self.bot.start(self.config['token'])
            return True
            
        except Exception as e:
            logger.error(f"Failed to start Discord bot: {e}")
            return False
    
    def start_bot_thread(self):
        """Start Discord bot in background thread"""
        if self.config.get('enabled') and self.config.get('token'):
            thread = threading.Thread(target=self._run_discord_bot, daemon=True)
            thread.start()
            logger.info("Discord bot started in background thread")
            return True
        return False
    
    def _run_discord_bot(self):
        """Run Discord bot in thread"""
        try:
            asyncio.run(self.start())
        except Exception as e:
            logger.error(f"Discord bot error: {e}")

# =====================
# TELEGRAM BOT
# =====================
class TelegramBot:
    """Telegram bot integration for Blue-Bear-V1"""
    
    def __init__(self, handler: CommandHandler, db: DatabaseManager):
        self.handler = handler
        self.db = db
        self.client = None
        self.running = False
        self.config = {}
    
    def load_config(self):
        """Load Telegram configuration"""
        config_file = os.path.join(CONFIG_DIR, "telegram.json")
        try:
            if os.path.exists(config_file):
                with open(config_file, 'r') as f:
                    self.config = json.load(f)
        except Exception as e:
            logger.error(f"Failed to load Telegram config: {e}")
    
    def save_config(self, api_id: str, api_hash: str, bot_token: str = None):
        """Save Telegram configuration"""
        self.config = {
            "api_id": api_id,
            "api_hash": api_hash,
            "bot_token": bot_token,
            "enabled": True
        }
        config_file = os.path.join(CONFIG_DIR, "telegram.json")
        try:
            with open(config_file, 'w') as f:
                json.dump(self.config, f, indent=4)
            return True
        except Exception as e:
            logger.error(f"Failed to save Telegram config: {e}")
            return False
    
    async def start(self):
        """Start Telegram bot"""
        if not TELETHON_AVAILABLE:
            logger.error("Telethon not installed")
            return False
        
        if not self.config.get('api_id') or not self.config.get('api_hash'):
            logger.error("Telegram API credentials not configured")
            return False
        
        try:
            self.client = TelegramClient('blue_bear_session', 
                                         self.config['api_id'],
                                         self.config['api_hash'])
            
            @self.client.on(events.NewMessage)
            async def message_handler(event):
                if event.message.text and event.message.text.startswith('/'):
                    cmd = event.message.text[1:].strip()
                    result = self.handler.execute_command(cmd, f"telegram/{event.sender_id}")
                    
                    output = result.get('output', '')
                    if len(output) > 4000:
                        output = output[:3900] + "\n... (truncated)"
                    
                    await event.reply(f"```{output}```\n*Time: {result.get('execution_time', 0):.2f}s*", 
                                     parse_mode='markdown')
            
            await self.client.start(bot_token=self.config.get('bot_token'))
            logger.info("Telegram bot connected")
            self.running = True
            await self.client.run_until_disconnected()
            return True
            
        except Exception as e:
            logger.error(f"Failed to start Telegram bot: {e}")
            return False
    
    def start_bot_thread(self):
        """Start Telegram bot in background thread"""
        if self.config.get('enabled'):
            thread = threading.Thread(target=self._run_telegram_bot, daemon=True)
            thread.start()
            logger.info("Telegram bot started in background thread")
            return True
        return False
    
    def _run_telegram_bot(self):
        """Run Telegram bot in thread"""
        try:
            asyncio.run(self.start())
        except Exception as e:
            logger.error(f"Telegram bot error: {e}")

# =====================
# SLACK BOT
# =====================
class SlackBot:
    """Slack bot integration for Blue-Bear-V1"""
    
    def __init__(self, handler: CommandHandler, db: DatabaseManager):
        self.handler = handler
        self.db = db
        self.client = None
        self.socket_client = None
        self.running = False
        self.config = {}
    
    def load_config(self):
        """Load Slack configuration"""
        config_file = os.path.join(CONFIG_DIR, "slack.json")
        try:
            if os.path.exists(config_file):
                with open(config_file, 'r') as f:
                    self.config = json.load(f)
        except Exception as e:
            logger.error(f"Failed to load Slack config: {e}")
    
    def save_config(self, bot_token: str, app_token: str = None):
        """Save Slack configuration"""
        self.config = {
            "bot_token": bot_token,
            "app_token": app_token,
            "enabled": True
        }
        config_file = os.path.join(CONFIG_DIR, "slack.json")
        try:
            with open(config_file, 'w') as f:
                json.dump(self.config, f, indent=4)
            return True
        except Exception as e:
            logger.error(f"Failed to save Slack config: {e}")
            return False
    
    def start(self):
        """Start Slack bot"""
        if not SLACK_AVAILABLE:
            logger.error("Slack SDK not installed")
            return False
        
        if not self.config.get('bot_token'):
            logger.error("Slack bot token not configured")
            return False
        
        try:
            self.client = WebClient(token=self.config['bot_token'])
            
            if self.config.get('app_token'):
                self.socket_client = SocketModeClient(
                    app_token=self.config['app_token'],
                    web_client=self.client
                )
                
                @self.socket_client.socket_mode_request_listeners.append
                def process_events(client, req: SocketModeRequest):
                    if req.type == "events_api":
                        event = req.payload.get("event", {})
                        if event.get("type") == "message" and event.get("text", "").startswith('!'):
                            cmd = event["text"][1:].strip()
                            result = self.handler.execute_command(cmd, f"slack/{event.get('user', 'unknown')}")
                            
                            self.client.chat_postMessage(
                                channel=event["channel"],
                                text=f"```{result.get('output', '')[:2000]}```\n*Time: {result.get('execution_time', 0):.2f}s*"
                            )
                
                self.socket_client.connect()
                logger.info("Slack bot connected (Socket Mode)")
                self.running = True
                
                while self.running:
                    time.sleep(1)
            else:
                logger.warning("Slack app token not provided. Limited functionality.")
                
            return True
            
        except Exception as e:
            logger.error(f"Failed to start Slack bot: {e}")
            return False
    
    def start_bot_thread(self):
        """Start Slack bot in background thread"""
        if self.config.get('enabled'):
            thread = threading.Thread(target=self.start, daemon=True)
            thread.start()
            logger.info("Slack bot started in background thread")
            return True
        return False

# =====================
# GOOGLE CHAT BOT
# =====================
class GoogleChatBot:
    """Google Chat bot integration for Blue-Bear-V1"""
    
    def __init__(self, handler: CommandHandler, db: DatabaseManager):
        self.handler = handler
        self.db = db
        self.running = False
        self.config = {}
        self.service = None
    
    def load_config(self):
        """Load Google Chat configuration"""
        config_file = os.path.join(CONFIG_DIR, "google_chat.json")
        try:
            if os.path.exists(config_file):
                with open(config_file, 'r') as f:
                    self.config = json.load(f)
        except Exception as e:
            logger.error(f"Failed to load Google Chat config: {e}")
    
    def save_config(self, credentials_file: str, project_id: str):
        """Save Google Chat configuration"""
        self.config = {
            "credentials_file": credentials_file,
            "project_id": project_id,
            "enabled": True
        }
        config_file = os.path.join(CONFIG_DIR, "google_chat.json")
        try:
            with open(config_file, 'w') as f:
                json.dump(self.config, f, indent=4)
            return True
        except Exception as e:
            logger.error(f"Failed to save Google Chat config: {e}")
            return False
    
    def start(self):
        """Start Google Chat bot"""
        if not GOOGLE_CHAT_AVAILABLE:
            logger.error("Google API client not installed")
            return False
        
        if not self.config.get('credentials_file'):
            logger.error("Google Chat credentials not configured")
            return False
        
        try:
            credentials = service_account.Credentials.from_service_account_file(
                self.config['credentials_file'],
                scopes=['https://www.googleapis.com/auth/chat.bot']
            )
            
            self.service = build('chat', 'v1', credentials=credentials)
            logger.info("Google Chat bot connected")
            self.running = True
            
            # Google Chat requires webhook setup - this is a placeholder
            # In production, you'd set up a webhook endpoint
            
            return True
            
        except Exception as e:
            logger.error(f"Failed to start Google Chat bot: {e}")
            return False
    
    def start_bot_thread(self):
        """Start Google Chat bot in background thread"""
        if self.config.get('enabled'):
            thread = threading.Thread(target=self.start, daemon=True)
            thread.start()
            logger.info("Google Chat bot started in background thread")
            return True
        return False

# =====================
# WEB DASHBOARD
# =====================
class WebDashboard:
    """Web dashboard for Blue-Bear-V1"""
    
    def __init__(self, handler: CommandHandler, db: DatabaseManager, threat_engine: ThreatDetectionEngine):
        self.handler = handler
        self.db = db
        self.threat_engine = threat_engine
        self.app = None
        self.socketio = None
        self.running = False
    
    def start(self, host: str = '0.0.0.0', port: int = 5000):
        """Start web dashboard"""
        if not WEB_AVAILABLE:
            logger.error("Flask not installed. Install with: pip install flask flask-socketio")
            return False
        
        try:
            self.app = Flask(__name__)
            self.app.config['SECRET_KEY'] = secrets.token_hex(32)
            CORS(self.app)
            self.socketio = SocketIO(self.app, cors_allowed_origins="*")
            
            @self.app.route('/')
            def index():
                return self._dashboard_html()
            
            @self.app.route('/api/command', methods=['POST'])
            def api_command():
                data = request.json
                command = data.get('command', '')
                source = data.get('source', 'web')
                
                if not command:
                    return jsonify({'error': 'No command provided'}), 400
                
                result = self.handler.execute_command(command, source)
                return jsonify(result)
            
            @self.app.route('/api/status')
            def api_status():
                stats = self.db.get_statistics()
                return jsonify({
                    'success': True,
                    'stats': stats,
                    'monitoring': self.threat_engine.monitoring
                })
            
            @self.app.route('/api/threats')
            def api_threats():
                limit = request.args.get('limit', 20, type=int)
                threats = self.db.get_threats(limit)
                return jsonify({'success': True, 'threats': threats})
            
            @self.app.route('/api/network-events')
            def api_network_events():
                limit = request.args.get('limit', 100, type=int)
                events = self.db.get_network_events(limit)
                return jsonify({'success': True, 'events': events})
            
            @self.app.route('/api/monitor/<action>', methods=['POST'])
            def api_monitor(action):
                if action == 'start':
                    result = self.threat_engine.start_monitoring()
                elif action == 'stop':
                    result = self.threat_engine.stop_monitoring()
                else:
                    return jsonify({'error': 'Invalid action'}), 400
                
                return jsonify(result)
            
            # WebSocket for real-time updates
            @self.socketio.on('connect')
            def handle_connect():
                emit('connected', {'message': 'Connected to Blue-Bear-V1'})
            
            self.running = True
            
            # Start in background thread
            thread = threading.Thread(
                target=lambda: self.socketio.run(self.app, host=host, port=port, allow_unsafe_werkzeug=True),
                daemon=True
            )
            thread.start()
            
            logger.info(f"Web dashboard started at http://{host}:{port}")
            return True
            
        except Exception as e:
            logger.error(f"Failed to start web dashboard: {e}")
            return False
    
    def _dashboard_html(self) -> str:
        """Get dashboard HTML"""
        return """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>🐻 Blue-Bear-V1 - Threat Detection Dashboard</title>
    <script src="https://cdn.socket.io/4.5.0/socket.io.min.js"></script>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background: linear-gradient(135deg, #0a0a2e 0%, #1a1a4e 100%);
            color: #e0e0e0;
            min-height: 100vh;
        }
        .header {
            background: linear-gradient(90deg, #0066CC 0%, #003366 100%);
            padding: 20px;
            text-align: center;
            border-bottom: 3px solid #00aaff;
        }
        .header h1 { font-size: 2.5em; color: #fff; }
        .header p { color: #aaddff; margin-top: 5px; }
        .container {
            display: grid;
            grid-template-columns: 1fr 1fr;
            gap: 20px;
            padding: 20px;
            max-width: 1600px;
            margin: 0 auto;
        }
        .card {
            background: rgba(20, 20, 50, 0.9);
            border: 1px solid #0066CC;
            border-radius: 10px;
            padding: 20px;
            box-shadow: 0 0 20px rgba(0, 102, 204, 0.3);
        }
        .card h2 {
            color: #00aaff;
            margin-bottom: 15px;
            border-bottom: 1px solid #0066CC;
            padding-bottom: 10px;
        }
        .stats-grid {
            display: grid;
            grid-template-columns: repeat(3, 1fr);
            gap: 15px;
        }
        .stat {
            text-align: center;
            padding: 15px;
            background: rgba(0, 102, 204, 0.2);
            border-radius: 8px;
        }
        .stat .value { font-size: 2em; font-weight: bold; color: #00ff88; }
        .stat .label { font-size: 0.9em; color: #aaa; }
        .stat.critical .value { color: #ff4444; }
        .stat.high .value { color: #ff8800; }
        .stat.medium .value { color: #ffcc00; }
        .command-input {
            display: flex;
            gap: 10px;
            margin-bottom: 15px;
        }
        .command-input input {
            flex: 1;
            padding: 12px;
            background: #0a0a2e;
            border: 1px solid #0066CC;
            border-radius: 5px;
            color: #fff;
            font-family: 'Courier New', monospace;
            font-size: 14px;
        }
        .command-input button {
            padding: 12px 24px;
            background: linear-gradient(90deg, #0066CC, #00aaff);
            border: none;
            border-radius: 5px;
            color: #fff;
            cursor: pointer;
            font-weight: bold;
            transition: all 0.3s;
        }
        .command-input button:hover { transform: scale(1.05); box-shadow: 0 0 20px rgba(0, 170, 255, 0.5); }
        .output {
            background: #0a0a1e;
            border: 1px solid #004488;
            border-radius: 5px;
            padding: 15px;
            min-height: 300px;
            max-height: 500px;
            overflow-y: auto;
            font-family: 'Courier New', monospace;
            font-size: 13px;
            white-space: pre-wrap;
            color: #00ff88;
        }
        .threat-list { max-height: 400px; overflow-y: auto; }
        .threat-item {
            padding: 10px;
            margin-bottom: 8px;
            border-radius: 5px;
            border-left: 4px solid;
        }
        .threat-item.CRITICAL { background: rgba(255, 68, 68, 0.2); border-color: #ff4444; }
        .threat-item.HIGH { background: rgba(255, 136, 0, 0.2); border-color: #ff8800; }
        .threat-item.MEDIUM { background: rgba(255, 204, 0, 0.2); border-color: #ffcc00; }
        .threat-item.LOW { background: rgba(0, 255, 136, 0.2); border-color: #00ff88; }
        .threat-type { font-weight: bold; color: #fff; }
        .threat-meta { font-size: 0.85em; color: #aaa; margin-top: 4px; }
        .btn {
            padding: 10px 20px;
            border: none;
            border-radius: 5px;
            cursor: pointer;
            font-weight: bold;
            transition: all 0.3s;
        }
        .btn-start { background: #00aa44; color: #fff; }
        .btn-stop { background: #cc0000; color: #fff; }
        .btn:hover { transform: scale(1.05); }
        .status-indicator {
            display: inline-block;
            width: 12px;
            height: 12px;
            border-radius: 50%;
            margin-right: 8px;
        }
        .status-active { background: #00ff88; box-shadow: 0 0 10px #00ff88; animation: pulse 2s infinite; }
        .status-inactive { background: #666; }
        @keyframes pulse { 0%, 100% { opacity: 1; } 50% { opacity: 0.5; } }
        @media (max-width: 768px) { .container { grid-template-columns: 1fr; } }
    </style>
</head>
<body>
    <div class="header">
        <h1>🐻 Blue-Bear-V1</h1>
        <p>Cyber Security Threat Detection & Response Platform</p>
    </div>
    
    <div class="container">
        <div class="card">
            <h2>📊 System Statistics</h2>
            <div class="stats-grid">
                <div class="stat">
                    <div class="value" id="total-commands">0</div>
                    <div class="label">Commands</div>
                </div>
                <div class="stat">
                    <div class="value" id="total-threats">0</div>
                    <div class="label">Total Threats</div>
                </div>
                <div class="stat critical">
                    <div class="value" id="active-threats">0</div>
                    <div class="label">Active Threats</div>
                </div>
                <div class="stat">
                    <div class="value" id="total-scans">0</div>
                    <div class="label">Scans</div>
                </div>
                <div class="stat">
                    <div class="value" id="ssh-connections">0</div>
                    <div class="label">SSH Sessions</div>
                </div>
                <div class="stat">
                    <div class="value" id="network-events">0</div>
                    <div class="label">Network Events</div>
                </div>
            </div>
            
            <h2 style="margin-top: 20px;">🔄 Monitoring Control</h2>
            <div style="display: flex; gap: 10px;">
                <button class="btn btn-start" onclick="startMonitor()">▶ Start Monitoring</button>
                <button class="btn btn-stop" onclick="stopMonitor()">⏹ Stop Monitoring</button>
            </div>
            <p style="margin-top: 10px;">
                Status: <span class="status-indicator status-inactive" id="monitor-status"></span>
                <span id="monitor-text">Inactive</span>
            </p>
        </div>
        
        <div class="card">
            <h2>🚨 Recent Threats</h2>
            <div class="threat-list" id="threat-list">
                <p style="color: #666;">No threats detected yet...</p>
            </div>
        </div>
        
        <div class="card" style="grid-column: span 2;">
            <h2>💻 Command Console</h2>
            <div class="command-input">
                <input type="text" id="command-input" placeholder="Enter command (e.g., ping google.com)..." 
                       onkeypress="if(event.key==='Enter') executeCommand()">
                <button onclick="executeCommand()">▶ Execute</button>
            </div>
            <div class="output" id="output">Blue-Bear-V1 Terminal Ready...
Type 'help' for available commands.</div>
        </div>
    </div>
    
    <script>
        const socket = io();
        
        socket.on('connect', () => {
            console.log('Connected to server');
        });
        
        socket.on('threat_alert', (data) => {
            addThreatToList(data);
            refreshStats();
        });
        
        async function refreshStats() {
            try {
                const response = await fetch('/api/status');
                const data = await response.json();
                
                if (data.success) {
                    document.getElementById('total-commands').textContent = data.stats.total_commands || 0;
                    document.getElementById('total-threats').textContent = data.stats.total_threats || 0;
                    document.getElementById('active-threats').textContent = data.stats.active_threats || 0;
                    document.getElementById('total-scans').textContent = data.stats.total_scans || 0;
                    document.getElementById('ssh-connections').textContent = data.stats.ssh_connections || 0;
                    document.getElementById('network-events').textContent = data.stats.network_events || 0;
                    
                    const statusEl = document.getElementById('monitor-status');
                    const textEl = document.getElementById('monitor-text');
                    
                    if (data.monitoring) {
                        statusEl.className = 'status-indicator status-active';
                        textEl.textContent = 'Active';
                        textEl.style.color = '#00ff88';
                    } else {
                        statusEl.className = 'status-indicator status-inactive';
                        textEl.textContent = 'Inactive';
                        textEl.style.color = '#666';
                    }
                }
            } catch (e) {
                console.error('Stats refresh error:', e);
            }
        }
        
        async function refreshThreats() {
            try {
                const response = await fetch('/api/threats?limit=20');
                const data = await response.json();
                
                if (data.success && data.threats.length > 0) {
                    const list = document.getElementById('threat-list');
                    list.innerHTML = data.threats.map(t => `
                        <div class="threat-item ${t.severity}">
                            <div class="threat-type">${t.threat_type} - ${t.severity}</div>
                            <div class="threat-meta">Source: ${t.source_ip} | Target: ${t.target}</div>
                            <div class="threat-meta">${t.description}</div>
                            <div class="threat-meta">${t.timestamp}</div>
                        </div>
                    `).join('');
                }
            } catch (e) {
                console.error('Threats refresh error:', e);
            }
        }
        
        async function executeCommand() {
            const input = document.getElementById('command-input');
            const output = document.getElementById('output');
            const command = input.value.trim();
            
            if (!command) return;
            
            output.textContent += `\n\n$ ${command}\n`;
            output.scrollTop = output.scrollHeight;
            
            try {
                const response = await fetch('/api/command', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ command: command })
                });
                
                const data = await response.json();
                output.textContent += data.output || data.error || 'No output';
                output.scrollTop = output.scrollHeight;
            } catch (e) {
                output.textContent += `\nError: ${e.message}`;
            }
            
            input.value = '';
            refreshStats();
        }
        
        async function startMonitor() {
            try {
                await fetch('/api/monitor/start', { method: 'POST' });
                refreshStats();
            } catch (e) {
                console.error('Start monitor error:', e);
            }
        }
        
        async function stopMonitor() {
            try {
                await fetch('/api/monitor/stop', { method: 'POST' });
                refreshStats();
            } catch (e) {
                console.error('Stop monitor error:', e);
            }
        }
        
        function addThreatToList(threat) {
            const list = document.getElementById('threat-list');
            const emptyMsg = list.querySelector('p');
            if (emptyMsg) emptyMsg.remove();
            
            const div = document.createElement('div');
            div.className = `threat-item ${threat.severity}`;
            div.innerHTML = `
                <div class="threat-type">${threat.threat_type} - ${threat.severity}</div>
                <div class="threat-meta">Source: ${threat.source_ip}</div>
                <div class="threat-meta">${threat.description}</div>
            `;
            list.insertBefore(div, list.firstChild);
        }
        
        // Auto-refresh every 10 seconds
        setInterval(refreshStats, 10000);
        setInterval(refreshThreats, 10000);
        
        // Initial load
        refreshStats();
        refreshThreats();
    </script>
</body>
</html>"""

# =====================
# MAIN APPLICATION
# =====================
class BlueBearV1:
    """Main application class for Blue-Bear-V1"""
    
    def __init__(self):
        self.db = DatabaseManager()
        self.threat_engine = ThreatDetectionEngine(self.db)
        self.network_monitor = NetworkMonitor(self.db)
        self.handler = CommandHandler(self.db, self.threat_engine, self.network_monitor)
        
        # Initialize bots
        self.discord_bot = DiscordBot(self.handler, self.db)
        self.telegram_bot = TelegramBot(self.handler, self.db)
        self.slack_bot = SlackBot(self.handler, self.db)
        self.google_chat_bot = GoogleChatBot(self.handler, self.db)
        self.web_dashboard = WebDashboard(self.handler, self.db, self.threat_engine)
        
        self.running = True
    
    def print_banner(self):
        """Print banner"""
        banner = f"""
{Colors.BOLD}{Colors.PRIMARY}
    ██████╗ ██╗     ██╗   ██╗███████╗    ██████╗ ███████╗ █████╗ ██████╗ 
    ██╔══██╗██║     ██║   ██║██╔════╝    ██╔══██╗██╔════╝██╔══██╗██╔══██╗
    ██████╔╝██║     ██║   ██║█████╗      ██████╔╝█████╗  ███████║██████╔╝
    ██╔══██╗██║     ██║   ██║██╔══╝      ██╔══██╗██╔══╝  ██╔══██║██╔══██╗
    ██████╔╝███████╗╚██████╔╝███████╗    ██████╔╝███████╗██║  ██║██║  ██║
    ╚═════╝ ╚══════╝ ╚═════╝ ╚══════╝    ╚═════╝ ╚══════╝╚═╝  ╚═╝╚═╝  ╚═╝
    
    BLUE-BEAR-V1 - Cyber Security Threat Detection & Response Platform
    Version: 1.0.0 | Author: Ian Kulani, MSc
{Colors.RESET}
{Colors.INFO}
    🔍 DETECT: DoS, DDoS, Doxxing, Port Scans, Brute Force, Malware
    🎭 SPOOF: IP, MAC, ARP, DNS Spoofing
    💥 ATTACK: ICMP, SYN, UDP, HTTP Floods (Authorized Testing Only)
    🎣 PHISH: 20+ Platforms with Credential Capture
    🔐 SSH: Remote Command Execution & File Transfer
    📡 COMMANDS: Ping, Traceroute, Nmap, Curl, Netcat, Netsh, SSH
    🤖 PLATFORMS: Discord, Telegram, Slack, Google Chat, Web Dashboard
{Colors.RESET}
{Colors.WARNING}    ⚠️  FOR AUTHORIZED SECURITY TESTING ONLY
    ⚠️  USE ONLY ON SYSTEMS YOU OWN OR HAVE PERMISSION TO TEST
{Colors.RESET}
"""
        print(banner)
    
    def setup_platforms(self):
        """Setup bot platforms"""
        print(f"\n{Colors.PRIMARY}🤖 Bot Platform Setup{Colors.RESET}")
        print(f"{Colors.PRIMARY}{'='*60}{Colors.RESET}")
        
        # Discord setup
        print(f"\n{Colors.INFO}📱 Discord Bot{Colors.RESET}")
        discord_token = input(f"{Colors.WARNING}Enter Discord bot token (or press Enter to skip): {Colors.RESET}").strip()
        if discord_token:
            prefix = input(f"{Colors.WARNING}Enter command prefix (default: !): {Colors.RESET}").strip() or "!"
            self.discord_bot.save_config(discord_token, prefix)
            if self.discord_bot.start_bot_thread():
                print(f"{Colors.SUCCESS}✅ Discord bot started!{Colors.RESET}")
        else:
            print(f"{Colors.DIM}⏭️ Discord bot skipped{Colors.RESET}")
        
        # Telegram setup
        print(f"\n{Colors.INFO}📱 Telegram Bot{Colors.RESET}")
        api_id = input(f"{Colors.WARNING}Enter Telegram API ID (or press Enter to skip): {Colors.RESET}").strip()
        if api_id:
            api_hash = input(f"{Colors.WARNING}Enter Telegram API Hash: {Colors.RESET}").strip()
            bot_token = input(f"{Colors.WARNING}Enter Telegram Bot Token (optional): {Colors.RESET}").strip()
            self.telegram_bot.save_config(api_id, api_hash, bot_token or None)
            if self.telegram_bot.start_bot_thread():
                print(f"{Colors.SUCCESS}✅ Telegram bot started!{Colors.RESET}")
        else:
            print(f"{Colors.DIM}⏭️ Telegram bot skipped{Colors.RESET}")
        
        # Slack setup
        print(f"\n{Colors.INFO}📱 Slack Bot{Colors.RESET}")
        slack_token = input(f"{Colors.WARNING}Enter Slack Bot Token (or press Enter to skip): {Colors.RESET}").strip()
        if slack_token:
            app_token = input(f"{Colors.WARNING}Enter Slack App Token (optional): {Colors.RESET}").strip()
            self.slack_bot.save_config(slack_token, app_token or None)
            if self.slack_bot.start_bot_thread():
                print(f"{Colors.SUCCESS}✅ Slack bot started!{Colors.RESET}")
        else:
            print(f"{Colors.DIM}⏭️ Slack bot skipped{Colors.RESET}")
        
        # Google Chat setup
        print(f"\n{Colors.INFO}📱 Google Chat Bot{Colors.RESET}")
        google_creds = input(f"{Colors.WARNING}Enter Google Chat credentials file path (or press Enter to skip): {Colors.RESET}").strip()
        if google_creds and os.path.exists(google_creds):
            project_id = input(f"{Colors.WARNING}Enter GCP Project ID: {Colors.RESET}").strip()
            self.google_chat_bot.save_config(google_creds, project_id)
            if self.google_chat_bot.start_bot_thread():
                print(f"{Colors.SUCCESS}✅ Google Chat bot started!{Colors.RESET}")
        else:
            print(f"{Colors.DIM}⏭️ Google Chat bot skipped{Colors.RESET}")
        
        # Web dashboard
        print(f"\n{Colors.INFO}🌐 Web Dashboard{Colors.RESET}")
        enable_web = input(f"{Colors.WARNING}Start web dashboard? (y/n): {Colors.RESET}").strip().lower()
        if enable_web == 'y':
            port = input(f"{Colors.WARNING}Enter port (default: 5000): {Colors.RESET}").strip() or "5000"
            if self.web_dashboard.start(port=int(port)):
                print(f"{Colors.SUCCESS}✅ Web dashboard started at http://localhost:{port}{Colors.RESET}")
        else:
            print(f"{Colors.DIM}⏭️ Web dashboard skipped{Colors.RESET}")
        
        print(f"\n{Colors.SUCCESS}✅ Platform setup complete!{Colors.RESET}")
    
    def run(self):
        """Main application loop"""
        os.system('cls' if os.name == 'nt' else 'clear')
        self.print_banner()
        
        # Load bot configurations
        self.discord_bot.load_config()
        self.telegram_bot.load_config()
        self.slack_bot.load_config()
        self.google_chat_bot.load_config()
        
        # Check if first run
        if not os.path.exists(os.path.join(CONFIG_DIR, "discord.json")):
            self.setup_platforms()
        else:
            # Start configured bots
            if self.discord_bot.config.get('enabled'):
                self.discord_bot.start_bot_thread()
            if self.telegram_bot.config.get('enabled'):
                self.telegram_bot.start_bot_thread()
            if self.slack_bot.config.get('enabled'):
                self.slack_bot.start_bot_thread()
            if self.google_chat_bot.config.get('enabled'):
                self.google_chat_bot.start_bot_thread()
        
        # Always start web dashboard
        self.web_dashboard.start(port=5000)
        
        print(f"\n{Colors.SUCCESS}✅ Blue-Bear-V1 ready!{Colors.RESET}")
        print(f"{Colors.INFO}📊 Database: {DATABASE_FILE}{Colors.RESET}")
        print(f"{Colors.INFO}📁 Reports: {REPORT_DIR}{Colors.RESET}")
        print(f"{Colors.INFO}🌐 Web Dashboard: http://localhost:5000{Colors.RESET}")
        print(f"\n{Colors.BOLD}Type 'help' for commands | 'exit' to quit{Colors.RESET}\n")
        
        # Start threat monitoring by default
        self.threat_engine.start_monitoring()
        self.network_monitor.start()
        print(f"{Colors.SUCCESS}✅ Threat detection monitoring started{Colors.RESET}\n")
        
        while self.running:
            try:
                prompt = f"{Colors.PRIMARY}🐻{Colors.RESET} "
                command = input(prompt).strip()
                
                if not command:
                    continue
                
                if command.lower() == 'exit' or command.lower() == 'quit':
                    self.running = False
                    print(f"{Colors.WARNING}👋 Shutting down Blue-Bear-V1...{Colors.RESET}")
                    break
                
                elif command.lower() == 'clear':
                    os.system('cls' if os.name == 'nt' else 'clear')
                    self.print_banner()
                    continue
                
                result = self.handler.execute_command(command, "cli")
                
                if result.get('success'):
                    output = result.get('output', '')
                    if isinstance(output, dict):
                        output = json.dumps(output, indent=2)
                    
                    print(output)
                    if result.get('execution_time'):
                        print(f"\n{Colors.SUCCESS}✅ Executed in {result['execution_time']:.2f}s{Colors.RESET}")
                else:
                    print(f"{Colors.ERROR}❌ Error: {result.get('output', 'Unknown error')}{Colors.RESET}")
                
            except KeyboardInterrupt:
                print(f"\n{Colors.WARNING}👋 Exiting...{Colors.RESET}")
                self.running = False
            except Exception as e:
                print(f"{Colors.ERROR}❌ Error: {e}{Colors.RESET}")
                logger.error(f"Command error: {e}")
        
        # Cleanup
        self.threat_engine.stop_monitoring()
        self.network_monitor.stop()
        self.db.close()
        
        print(f"\n{Colors.SUCCESS}✅ Shutdown complete.{Colors.RESET}")

# =====================
# MAIN ENTRY POINT
# =====================
def main():
    """Main entry point"""
    try:
        if sys.version_info < (3, 7):
            print(f"{Colors.ERROR}❌ Python 3.7 or higher required{Colors.RESET}")
            sys.exit(1)
        
        # Check for root privileges
        if platform.system().lower() == 'linux' and os.geteuid() != 0:
            print(f"{Colors.WARNING}⚠️  Warning: Running without root privileges{Colors.RESET}")
            print(f"{Colors.WARNING}   Advanced features may not work properly{Colors.RESET}")
            print(f"{Colors.WARNING}   Run with sudo for full functionality{Colors.RESET}")
            time.sleep(2)
        
        app = BlueBearV1()
        app.run()
        
    except KeyboardInterrupt:
        print(f"\n{Colors.WARNING}👋 Goodbye!{Colors.RESET}")
    except Exception as e:
        print(f"\n{Colors.ERROR}❌ Fatal error: {e}{Colors.RESET}")
        traceback.print_exc()
        sys.exit(1)

if __name__ == "__main__":
    main()
