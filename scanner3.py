#!/usr/bin/env python3
"""
Enhanced Application Security Scanner with Complete Web Application Testing,
Docker Benchmark Reporting, and Comprehensive Vulnerability Scanning
"""

import os
import sys
import subprocess
import importlib
import requests
import re
import ssl
import socket
import csv
import json
import urllib3
import warnings
import zipfile
import io
import getpass
import xml.etree.ElementTree as ET
from datetime import datetime
from urllib.parse import urljoin, urlparse, quote, urlencode
from bs4 import BeautifulSoup
import dns.resolver
import threading
from queue import Queue

# Disable warnings
warnings.filterwarnings('ignore')
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

def install_dependencies():
    """Install required Python packages"""
    required_packages = [
        'requests', 'beautifulsoup4', 'reportlab', 'dnspython', 'urllib3'
    ]
    
    print("Installing required dependencies...")
    for package in required_packages:
        try:
            importlib.import_module(package.replace('-', '_'))
        except ImportError:
            print(f"Installing {package}...")
            subprocess.check_call([sys.executable, '-m', 'pip', 'install', package])
    
    # Try to import reportlab which is needed for PDF generation
    try:
        from reportlab.lib.pagesizes import letter
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
        from reportlab.lib.styles import getSampleStyleSheet
        from reportlab.lib import colors
        from reportlab.lib.units import inch
    except ImportError:
        print("Installing reportlab...")
        subprocess.check_call([sys.executable, '-m', 'pip', 'install', 'reportlab'])
    
    print("All dependencies installed successfully!")

# Install dependencies before proceeding
install_dependencies()

# Now import the reportlab components
from reportlab.lib.pagesizes import letter
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib import colors
from reportlab.lib.units import inch

class URLSpider:
    """Spider to crawl and discover URLs on the target website"""
    
    def __init__(self, target_url, session):
        self.target_url = target_url
        self.session = session
        self.discovered_urls = set()
        self.queue = Queue()
        self.queue.put(target_url)
        self.discovered_urls.add(target_url)
        self.max_urls = 100  # Limit to prevent excessive crawling
        
    def extract_urls(self, url, content):
        """Extract URLs from page content"""
        urls = set()
        soup = BeautifulSoup(content, 'html.parser')
        
        # Extract from href attributes
        for link in soup.find_all('a', href=True):
            href = link['href']
            full_url = urljoin(url, href)
            if self.is_valid_url(full_url):
                urls.add(full_url)
        
        # Extract from form actions
        for form in soup.find_all('form', action=True):
            action = form['action']
            full_url = urljoin(url, action)
            if self.is_valid_url(full_url):
                urls.add(full_url)
        
        # Extract from script sources
        for script in soup.find_all('script', src=True):
            src = script['src']
            full_url = urljoin(url, src)
            if self.is_valid_url(full_url):
                urls.add(full_url)
        
        # Extract from iframe sources
        for iframe in soup.find_all('iframe', src=True):
            src = iframe['src']
            full_url = urljoin(url, src)
            if self.is_valid_url(full_url):
                urls.add(full_url)
        
        # Extract from meta refresh
        for meta in soup.find_all('meta', attrs={'http-equiv': 'refresh'}):
            content = meta.get('content', '')
            if 'url=' in content.lower():
                url_part = content.split('url=', 1)[1]
                full_url = urljoin(url, url_part)
                if self.is_valid_url(full_url):
                    urls.add(full_url)
        
        return urls
    
    def is_valid_url(self, url):
        """Check if URL is valid and within target domain"""
        parsed_target = urlparse(self.target_url)
        parsed_url = urlparse(url)
        
        # Check if same domain
        if parsed_url.netloc != parsed_target.netloc:
            return False
        
        # Check if valid scheme
        if parsed_url.scheme not in ['http', 'https']:
            return False
            
        return True
    
    def crawl(self):
        """Crawl the website to discover URLs"""
        print(f"[*] Crawling {self.target_url} for hidden URLs...")
        
        while not self.queue.empty() and len(self.discovered_urls) < self.max_urls:
            url = self.queue.get()
            
            try:
                response = self.session.get(url, timeout=10, verify=False)
                if response.status_code == 200:
                    # Extract URLs from this page
                    new_urls = self.extract_urls(url, response.text)
                    
                    for new_url in new_urls:
                        if new_url not in self.discovered_urls:
                            self.discovered_urls.add(new_url)
                            self.queue.put(new_url)
                            print(f"[*] Discovered URL: {new_url}")
            
            except Exception as e:
                print(f"[!] Error crawling {url}: {e}")
        
        print(f"[*] Crawling completed. Found {len(self.discovered_urls)} URLs.")
        return list(self.discovered_urls)

class AdvancedSecurityScanner:
    def __init__(self, target_url):
        self.target_url = target_url
        self.session = requests.Session()
        self.session.verify = False
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36'
        })
        self.findings = []
        self.spider = URLSpider(target_url, self.session)
        self.auth_credentials = None
        self.docker_benchmark_results = []
        
    def set_auth_credentials(self, username, password):
        """Set authentication credentials for white-box testing"""
        self.auth_credentials = {'username': username, 'password': password}
        self.session.auth = (username, password)
        
    def log_finding(self, severity, category, message, evidence=None):
        """Log security findings with consistent formatting"""
        finding = {
            "severity": severity,
            "category": category,
            "message": message,
            "evidence": evidence
        }
        self.findings.append(finding)
        print(f"[{severity.upper()}] {category}: {message}")
        if evidence:
            print(f"   Evidence: {evidence}")
    
    def discover_urls(self):
        """Discover all URLs on the target website"""
        return self.spider.crawl()
    
    def check_login_forms(self, urls):
        """Check for login forms and prompt for credentials"""
        login_forms = []
        
        for url in urls:
            try:
                response = self.session.get(url, timeout=10)
                soup = BeautifulSoup(response.text, 'html.parser')
                
                forms = soup.find_all('form')
                for form in forms:
                    inputs = form.find_all('input')
                    has_username = False
                    has_password = False
                    
                    for input_field in inputs:
                        input_type = input_field.get('type', '').lower()
                        input_name = input_field.get('name', '').lower()
                        
                        if input_type == 'text' and any(x in input_name for x in ['user', 'name', 'email', 'login']):
                            has_username = True
                        elif input_type == 'password':
                            has_password = True
                    
                    if has_username and has_password:
                        login_forms.append({
                            'url': url,
                            'form': form,
                            'action': form.get('action', ''),
                            'method': form.get('method', 'get').lower()
                        })
                        print(f"[*] Found login form at: {url}")
                        
            except Exception as e:
                print(f"[!] Error checking {url} for login forms: {e}")
        
        return login_forms
    
    def white_box_testing(self, login_forms):
        """Perform white-box testing if credentials are provided"""
        if not self.auth_credentials:
            print("[*] No credentials provided, skipping white-box testing")
            return
        
        print("[*] Starting white-box testing with provided credentials...")
        
        for form_info in login_forms:
            try:
                form_action = form_info['action']
                form_method = form_info['method']
                form_url = urljoin(form_info['url'], form_action)
                
                # Extract form inputs
                form_data = {}
                inputs = form_info['form'].find_all('input')
                
                for input_field in inputs:
                    name = input_field.get('name')
                    input_type = input_field.get('type', '').lower()
                    value = input_field.get('value', '')
                    
                    if name:
                        # Pre-fill known credentials
                        if input_type == 'text' and any(x in name.lower() for x in ['user', 'name', 'email', 'login']):
                            form_data[name] = self.auth_credentials['username']
                        elif input_type == 'password':
                            form_data[name] = self.auth_credentials['password']
                        else:
                            form_data[name] = value
                
                # Submit the form
                if form_method == 'post':
                    response = self.session.post(form_url, data=form_data, timeout=10)
                else:
                    response = self.session.get(form_url, params=form_data, timeout=10)
                
                # Check if login was successful
                if response.status_code == 200:
                    # Check for common indicators of successful login
                    if any(indicator in response.text.lower() for indicator in 
                          ['dashboard', 'welcome', 'logout', 'my account', 'profile']):
                        self.log_finding("info", "Authentication", 
                                       "Successfully authenticated with provided credentials",
                                       f"URL: {form_url}")
                        
                        # Now test authenticated endpoints
                        self.test_authenticated_endpoints(response.text, form_url)
                    else:
                        self.log_finding("info", "Authentication", 
                                       "Authentication attempt completed but success unclear",
                                       f"URL: {form_url}, Status: {response.status_code}")
                
            except Exception as e:
                self.log_finding("info", "Authentication", 
                               f"Error during authentication test: {str(e)}",
                               f"URL: {form_info['url']}")
    
    def test_authenticated_endpoints(self, content, base_url):
        """Test authenticated endpoints for vulnerabilities"""
        soup = BeautifulSoup(content, 'html.parser')
        
        # Extract links from authenticated page
        auth_urls = set()
        for link in soup.find_all('a', href=True):
            href = link['href']
            full_url = urljoin(base_url, href)
            if self.spider.is_valid_url(full_url):
                auth_urls.add(full_url)
        
        # Test authenticated endpoints for vulnerabilities
        for url in auth_urls:
            self.test_endpoint(url)
    
    def test_endpoint(self, url):
        """Test a specific endpoint for vulnerabilities"""
        print(f"[*] Testing endpoint: {url}")
        
        # Test for common vulnerabilities in authenticated endpoints
        try:
            response = self.session.get(url, timeout=10)
            
            # Check for sensitive data exposure
            self.check_sensitive_data(response.text, url)
            
            # Test for IDOR (Insecure Direct Object Reference)
            self.test_idor(url)
            
            # Test for broken access control
            self.test_access_control(url)
            
        except Exception as e:
            print(f"[!] Error testing endpoint {url}: {e}")
    
    def check_sensitive_data(self, content, url):
        """Check for sensitive data exposure"""
        # Check for API keys, tokens, etc.
        patterns = {
            'API Key': r'[a-zA-Z0-9]{32,}',
            'JWT Token': r'eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+',
            'Email': r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}',
            'Credit Card': r'\b(?:\d{4}[- ]?){3}\d{4}\b',
            'SSN': r'\b\d{3}[-]?\d{2}[-]?\d{4}\b'
        }
        
        for data_type, pattern in patterns.items():
            matches = re.findall(pattern, content)
            if matches:
                self.log_finding("high", "Sensitive Data Exposure", 
                               f"Potential {data_type} exposure in response",
                               f"URL: {url}, Found: {', '.join(set(matches))[:100]}...")
    
    def test_idor(self, url):
        """Test for Insecure Direct Object Reference"""
        # Look for numeric IDs in URL
        parsed_url = urlparse(url)
        path_segments = parsed_url.path.split('/')
        
        for segment in path_segments:
            if segment.isdigit():
                # Try to access other IDs
                test_id = int(segment) + 1
                test_url = url.replace(segment, str(test_id))
                
                try:
                    response = self.session.get(test_url, timeout=10)
                    if response.status_code == 200:
                        self.log_finding("medium", "IDOR", 
                                       "Potential Insecure Direct Object Reference vulnerability",
                                       f"URL: {test_url}, Original: {url}")
                        break
                except:
                    continue
    
    def test_access_control(self, url):
        """Test for broken access control"""
        # Try to access the URL without authentication
        try:
            with requests.Session() as anon_session:
                response = anon_session.get(url, timeout=10, verify=False)
                if response.status_code == 200:
                    self.log_finding("high", "Access Control", 
                                   "Broken access control - unauthorized access allowed",
                                   f"URL: {url}")
        except:
            pass
    
    def check_clickjacking(self, url):
        """Check for clickjacking vulnerabilities"""
        try:
            response = self.session.get(url)
            headers = response.headers
            
            # Check for X-Frame-Options header
            x_frame_options = headers.get('X-Frame-Options', '').lower()
            content_security_policy = headers.get('Content-Security-Policy', '').lower()
            
            if not x_frame_options and 'frame-ancestors' not in content_security_policy:
                self.log_finding("high", "Clickjacking", 
                               "Website is vulnerable to clickjacking attacks",
                               f"URL: {url}, Missing X-Frame-Options header and frame-ancestors in CSP")
            
            # Test with iframe
            test_html = f"""
            <html>
            <body>
                <iframe src="{url}" width="500" height="500"></iframe>
                <div style="position:absolute;top:50px;left:50px;z-index:9999;">
                    <h1>CLICKJACKING TEST</h1>
                    <button>Fake Button</button>
                </div>
            </body>
            </html>
            """
            
            # Test if the site can be framed
            if "X-Frame-Options" not in headers and "frame-ancestors" not in content_security_policy:
                self.log_finding("medium", "Clickjacking", 
                               "Website can be framed (potential clickjacking risk)",
                               f"URL: {url}, No frame protection headers detected")
                
        except Exception as e:
            self.log_finding("info", "Clickjacking", f"Error during clickjacking test: {str(e)}", f"URL: {url}")
    
    def check_cors(self, url):
        """Check for CORS misconfigurations"""
        cors_test_headers = {
            'Origin': 'https://evil.com',
            'Access-Control-Request-Method': 'GET',
            'Access-Control-Request-Headers': 'X-Custom-Header'
        }
        
        try:
            # Test OPTIONS request
            response = self.session.options(url, headers=cors_test_headers)
            cors_headers = response.headers
            
            # Check for overly permissive CORS
            if 'Access-Control-Allow-Origin' in cors_headers:
                allow_origin = cors_headers['Access-Control-Allow-Origin']
                if allow_origin == '*' or 'evil.com' in allow_origin:
                    self.log_finding("high", "CORS", 
                                   "Overly permissive CORS configuration",
                                   f"URL: {url}, Access-Control-Allow-Origin: {allow_origin}")
            
            # Test with different origins
            test_origins = [
                'https://attacker.com',
                'http://localhost',
                'null',
                'https://google.com'
            ]
            
            for origin in test_origins:
                test_headers = {'Origin': origin}
                try:
                    test_response = self.session.get(url, headers=test_headers)
                    if 'Access-Control-Allow-Origin' in test_response.headers:
                        allowed_origin = test_response.headers['Access-Control-Allow-Origin']
                        if allowed_origin == origin or allowed_origin == '*':
                            self.log_finding("medium", "CORS", 
                                           f"CORS allows origin: {origin}",
                                           f"URL: {url}, Access-Control-Allow-Origin: {allowed_origin}")
                except:
                    continue
                    
        except Exception as e:
            self.log_finding("info", "CORS", f"Error during CORS testing: {str(e)}", f"URL: {url}")
    
    def check_js_ip_exposure(self, url):
        """Check for IP addresses in JavaScript files and source code"""
        try:
            response = self.session.get(url)
            soup = BeautifulSoup(response.text, 'html.parser')
            
            # Check all script tags
            for script in soup.find_all('script'):
                if script.get('src'):
                    js_url = urljoin(url, script['src'])
                    try:
                        js_response = self.session.get(js_url, timeout=10)
                        self._scan_for_ips(js_response.text, f"JavaScript file: {js_url}", url)
                    except:
                        continue
                else:
                    # Inline script
                    self._scan_for_ips(script.string, "Inline JavaScript", url)
            
            # Check HTML content for IPs
            self._scan_for_ips(response.text, "HTML content", url)
            
            # Check CSS files
            for link in soup.find_all('link', {'rel': 'stylesheet'}):
                if link.get('href'):
                    css_url = urljoin(url, link['href'])
                    try:
                        css_response = self.session.get(css_url, timeout=10)
                        self._scan_for_ips(css_response.text, f"CSS file: {css_url}", url)
                    except:
                        continue
            
            # Check JSON files
            json_pattern = re.compile(r'\.json$')
            for link in soup.find_all('a', href=True):
                if json_pattern.search(link['href']):
                    json_url = urljoin(url, link['href'])
                    try:
                        json_response = self.session.get(json_url, timeout=10)
                        self._scan_for_ips(json_response.text, f"JSON file: {json_url}", url)
                    except:
                        continue
            
        except Exception as e:
            self.log_finding("info", "JS IP Exposure", f"Error during check: {str(e)}", f"URL: {url}")
    
    def _scan_for_ips(self, content, context, url):
        """Scan content for IP addresses"""
        if not content:
            return
            
        # IPv4 pattern
        ipv4_pattern = r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
        # IPv6 pattern (simplified)
        ipv6_pattern = r'([0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}|::1'
        
        ipv4_matches = re.findall(ipv4_pattern, content)
        ipv6_matches = re.findall(ipv6_pattern, content)
        
        # Filter out common false positives
        filtered_ipv4 = []
        for ip in ipv4_matches:
            # Skip common placeholder IPs
            if not ip.startswith(('0.', '127.', '192.168.', '10.', '172.16.', '169.254.')):
                filtered_ipv4.append(ip)
        
        if filtered_ipv4:
            self.log_finding("medium", "IP Exposure", 
                            f"Found IPv4 addresses in {context}", 
                            f"URL: {url}, IPs: {', '.join(set(filtered_ipv4))}")
        
        if ipv6_matches:
            self.log_finding("medium", "IP Exposure", 
                            f"Found IPv6 addresses in {context}", 
                            f"URL: {url}, IPs: {', '.join(set(ipv6_matches))}")

    def check_xss(self, url):
        """Test for XSS vulnerabilities with extensive payloads"""
        # XSS payloads for testing
        xss_payloads = [
            "<script>alert('XSS')</script>",
            "<img src=x onerror=alert('XSS')>",
            "<svg onload=alert('XSS')>",
            "javascript:alert('XSS')",
            "\" onload=\"alert('XSS')\"",
            "' onload=\"alert('XSS')\"",
            "javascript:alert(document.domain)",
            "javascript:alert(document.cookie)",
            "<script>alert`XSS`</script>",
            "<script>eval('al'+'ert(\"XSS\")')</script>"
        ]
        
        try:
            response = self.session.get(url)
            soup = BeautifulSoup(response.text, 'html.parser')
            forms = soup.find_all('form')
            
            # Get URL parameters
            parsed_url = urlparse(url)
            query_params = {}
            if parsed_url.query:
                for param in parsed_url.query.split('&'):
                    if '=' in param:
                        key, value = param.split('=', 1)
                        query_params[key] = value
            
            # Add test parameters if none exist
            if not query_params:
                query_params['q'] = 'test'
                query_params['id'] = '1'
                query_params['name'] = 'test'
                query_params['search'] = 'test'
            
            # Test each payload in URL parameters
            for payload in xss_payloads:
                test_params = {}
                for param in query_params:
                    test_params[param] = payload
                
                try:
                    test_response = self.session.get(url, params=test_params, timeout=10)
                    if payload in test_response.text and not any(
                        x in test_response.text for x in ['&lt;script&gt;', '&lt;', '&gt;', '&amp;']
                    ):
                        self.log_finding("high", "XSS", 
                                        "Reflected XSS vulnerability found", 
                                        f"URL: {url}, Payload: {payload}, Parameter: {param}")
                        break
                except:
                    continue
            
            # Test forms
            for form in forms:
                form_action = form.get('action')
                if form_action:
                    form_url = urljoin(url, form_action)
                else:
                    form_url = url
                
                form_method = form.get('method', 'get').lower()
                inputs = form.find_all('input')
                form_data = {}
                
                for input_field in inputs:
                    name = input_field.get('name')
                    input_type = input_field.get('type', 'text').lower()
                    if name and input_type in ['text', 'search', 'email', 'password', 'url', 'number']:
                        form_data[name] = payload
                
                if form_data:
                    try:
                        if form_method == 'post':
                            test_response = self.session.post(form_url, data=form_data, timeout=10)
                        else:
                            test_response = self.session.get(form_url, params=form_data, timeout=10)
                        
                        if payload in test_response.text and not any(
                            x in test_response.text for x in ['&lt;script&gt;', '&lt;', '&gt;', '&amp;']
                        ):
                            self.log_finding("high", "XSS", 
                                            "Reflected XSS vulnerability found in form", 
                                            f"URL: {form_url}, Payload: {payload}")
                            break
                    except:
                        continue
                    
        except Exception as e:
            self.log_finding("info", "XSS", f"Error during XSS testing: {str(e)}", f"URL: {url}")

    def check_sql_injection(self, url):
        """Test for SQL injection vulnerabilities"""
        # SQLi payloads for testing
        sql_payloads = [
            "' OR '1'='1'--",
            "' OR '1'='1'/*",
            "admin'--",
            "admin'/*",
            "admin'#",
            "' OR 1=1--",
            "' OR 1=1 LIMIT 1--",
            "' UNION SELECT NULL, version()--",
            "' AND (SELECT 1/0)--",  # Error-based
            "' AND (SELECT pg_sleep(5))--",  # Time-based
            "'; DROP TABLE users;--",  # Stacked queries
            "'/*/OR/*/1=1--",  # Bypass techniques
        ]
        
        try:
            response = self.session.get(url)
            soup = BeautifulSoup(response.text, 'html.parser')
            
            # Get URL parameters
            parsed_url = urlparse(url)
            query_params = {}
            if parsed_url.query:
                for param in parsed_url.query.split('&'):
                    if '=' in param:
                        key, value = param.split('=', 1)
                        query_params[key] = value
            
            # Add test parameters if none exist
            if not query_params:
                query_params['id'] = '1'
                query_params['user'] = 'test'
                query_params['name'] = 'test'
                query_params['search'] = 'test'
            
            # Test each payload
            for payload in sql_payloads:
                test_params = {}
                for param in query_params:
                    test_params[param] = payload
                
                try:
                    start_time = datetime.now()
                    test_response = self.session.get(url, params=test_params, timeout=15)
                    response_time = (datetime.now() - start_time).total_seconds()
                    
                    # Check for common database error messages
                    error_patterns = [
                        "sql", "syntax error", "type mismatch", "failed to convert",
                        "invalid input syntax", "division by zero", "cannot cast",
                        "malformed array literal", "column reference.*ambiguous",
                        "relation.*does not exist", "permission denied", "role.*does not exist"
                    ]
                    
                    content_lower = test_response.text.lower()
                    for pattern in error_patterns:
                        if pattern in content_lower:
                            self.log_finding("high", "SQL Injection", 
                                            "Possible SQL injection vulnerability", 
                                            f"URL: {url}, Payload: {payload}, Error: {pattern}")
                            break
                    
                    # Check for time-based SQLi
                    if response_time > 5:
                        self.log_finding("high", "SQL Injection", 
                                        "Possible time-based SQL injection", 
                                        f"URL: {url}, Payload: {payload}, Response time: {response_time}s")
                        
                except requests.exceptions.Timeout:
                    self.log_finding("high", "SQL Injection", 
                                    "Possible time-based SQL injection (timeout)", 
                                    f"URL: {url}, Payload: {payload}")
                except Exception as e:
                    continue
                    
            # Test forms for SQLi
            forms = soup.find_all('form')
            for form in forms:
                form_action = form.get('action')
                if form_action:
                    form_url = urljoin(url, form_action)
                else:
                    form_url = url
                
                form_method = form.get('method', 'get').lower()
                inputs = form.find_all('input')
                form_data = {}
                
                for input_field in inputs:
                    name = input_field.get('name')
                    input_type = input_field.get('type', 'text').lower()
                    if name and input_type in ['text', 'search', 'email', 'password', 'url', 'number']:
                        form_data[name] = payload
                
                if form_data:
                    try:
                        start_time = datetime.now()
                        if form_method == 'post':
                            test_response = self.session.post(form_url, data=form_data, timeout=15)
                        else:
                            test_response = self.session.get(form_url, params=form_data, timeout=15)
                        response_time = (datetime.now() - start_time).total_seconds()
                        
                        # Check for errors
                        content_lower = test_response.text.lower()
                        for pattern in error_patterns:
                            if pattern in content_lower:
                                self.log_finding("high", "SQL Injection", 
                                                "Possible SQL injection vulnerability in form", 
                                                f"URL: {form_url}, Payload: {payload}, Error: {pattern}")
                                break
                        
                        # Check for time-based SQLi
                        if response_time > 5:
                            self.log_finding("high", "SQL Injection", 
                                            "Possible time-based SQL injection in form", 
                                            f"URL: {form_url}, Payload: {payload}, Response time: {response_time}s")
                            
                    except requests.exceptions.Timeout:
                        self.log_finding("high", "SQL Injection", 
                                        "Possible time-based SQL injection in form (timeout)", 
                                        f"URL: {form_url}, Payload: {payload}")
                    except Exception as e:
                        continue
                    
        except Exception as e:
            self.log_finding("info", "SQL Injection", f"Error during SQLi testing: {str(e)}", f"URL: {url}")

    def check_ssl_tls(self, url):
        """Check SSL/TLS configuration and certificate details"""
        try:
            hostname = urlparse(url).hostname
            port = urlparse(url).port or 443
            
            context = ssl.create_default_context()
            with socket.create_connection((hostname, port)) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert = ssock.getpeercert()
                    cipher = ssock.cipher()
                    
                    # Check certificate expiration
                    cert_expires = datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
                    days_until_expiry = (cert_expires - datetime.now()).days
                    
                    if days_until_expiry < 30:
                        self.log_finding("high", "SSL/TLS", 
                                        "SSL certificate expires soon", 
                                        f"Host: {hostname}, Expires in: {days_until_expiry} days")
                    
                    # Check cipher strength
                    cipher_name, cipher_version, cipher_bits = cipher
                    if cipher_bits < 128:
                        self.log_finding("high", "SSL/TLS", 
                                        "Weak cipher suite", 
                                        f"Host: {hostname}, Cipher: {cipher_name}, Bits: {cipher_bits}")
                    
                    # Check TLS version
                    if hasattr(ssl, 'PROTOCOL_TLS') and hasattr(ssock, 'version'):
                        tls_version = ssock.version()
                        if 'TLSv1' in tls_version and 'TLSv1.2' not in tls_version and 'TLSv1.3' not in tls_version:
                            self.log_finding("high", "SSL/TLS", 
                                            "Outdated TLS version", 
                                            f"Host: {hostname}, Version: {tls_version}")
                    
        except ssl.SSLError as e:
            self.log_finding("high", "SSL/TLS", 
                            "SSL/TLS configuration error", 
                            f"Host: {hostname}, Error: {str(e)}")
        except Exception as e:
            self.log_finding("info", "SSL/TLS", 
                            f"Error during SSL/TLS check: {str(e)}", 
                            f"Host: {hostname}")

    def check_server_info(self, url):
        """Check for server information disclosure"""
        try:
            response = self.session.get(url)
            headers = response.headers
            
            # Check for server header
            server_header = headers.get('Server', '')
            if server_header:
                self.log_finding("info", "Server Info", 
                                "Server header exposed", 
                                f"URL: {url}, Server: {server_header}")
            
            # Check for X-Powered-By header
            powered_by = headers.get('X-Powered-By', '')
            if powered_by:
                self.log_finding("info", "Server Info", 
                                "X-Powered-By header exposed", 
                                f"URL: {url}, Powered By: {powered_by}")
            
            # Check for framework information
            if 'X-Generator' in headers:
                self.log_finding("info", "Server Info", 
                                "Framework generator exposed", 
                                f"URL: {url}, Generator: {headers['X-Generator']}")
            
            # Check for other information headers
            info_headers = ['X-AspNet-Version', 'X-AspNetMvc-Version', 'X-Runtime', 'X-Version']
            for header in info_headers:
                if header in headers:
                    self.log_finding("info", "Server Info", 
                                    f"{header} exposed", 
                                    f"URL: {url}, {header}: {headers[header]}")
            
            # Check HTML for framework information
            soup = BeautifulSoup(response.text, 'html.parser')
            meta_generator = soup.find('meta', attrs={'name': 'generator'})
            if meta_generator and meta_generator.get('content'):
                self.log_finding("info", "Server Info", 
                                "HTML meta generator tag exposed", 
                                f"URL: {url}, Generator: {meta_generator['content']}")
            
            # Check for common framework patterns
            framework_patterns = {
                'WordPress': ['wp-content', 'wp-includes', 'wp-admin', 'wordpress'],
                'Joomla': ['joomla', 'media/jui', 'templates/ja_'],
                'Drupal': ['drupal', 'sites/all', 'misc/drupal'],
                'ASP.NET': ['__VIEWSTATE', '__EVentVALIDATION', 'aspnet'],
                'Laravel': ['laravel', '/storage/', '/vendor/laravel'],
                'Ruby on Rails': ['rails', 'ruby', '/assets/application-']
            }
            
            for framework, patterns in framework_patterns.items():
                for pattern in patterns:
                    if pattern in response.text.lower():
                        self.log_finding("info", "Server Info", 
                                        f"Possible {framework} framework detected", 
                                        f"URL: {url}, Pattern: {pattern}")
                        break
            
        except Exception as e:
            self.log_finding("info", "Server Info", 
                            f"Error during server info check: {str(e)}", 
                            f"URL: {url}")

    def check_security_headers(self, url):
        """Check for security headers"""
        try:
            response = self.session.get(url)
            headers = response.headers
            
            security_headers = {
                'Strict-Transport-Security': {
                    'required': True,
                    'description': 'Ensures HTTPS is used and prevents SSL stripping attacks'
                },
                'X-Content-Type-Options': {
                    'required': True,
                    'description': 'Prevents MIME type sniffing'
                },
                'X-Frame-Options': {
                    'required': True,
                    'description': 'Protects against clickjacking attacks'
                },
                'X-XSS-Protection': {
                    'required': False,  # Deprecated but still useful
                    'description': 'Enables browser XSS protection'
                },
                'Content-Security-Policy': {
                    'required': True,
                    'description': 'Prevents XSS and other code injection attacks'
                },
                'Referrer-Policy': {
                    'required': False,
                    'description': 'Controls referrer information in headers'
                },
                'Permissions-Policy': {
                    'required': False,
                    'description': 'Controls browser features and APIs'
                }
            }
            
            for header, info in security_headers.items():
                if header not in headers and info['required']:
                    self.log_finding("medium", "Security Headers", 
                                    f"Missing recommended security header: {header}", 
                                    f"URL: {url}, Description: {info['description']}")
                elif header in headers:
                    header_value = headers[header]
                    # Validate header values
                    if header == 'Strict-Transport-Security' and 'max-age' not in header_value:
                        self.log_finding("medium", "Security Headers", 
                                        f"Invalid HSTS header: missing max-age", 
                                        f"URL: {url}, Header: {header_value}")
                    elif header == 'X-Frame-Options' and header_value.upper() not in ['DENY', 'SAMEORIGIN']:
                        self.log_finding("medium", "Security Headers", 
                                        f"Invalid X-Frame-Options header", 
                                        f"URL: {url}, Header: {header_value}")
            
        except Exception as e:
            self.log_finding("info", "Security Headers", 
                            f"Error during security headers check: {str(e)}", 
                            f"URL: {url}")

    def check_directory_listing(self, url):
        """Check for directory listing vulnerabilities"""
        directories_to_test = [
            'admin', 'backup', 'backups', 'config', 'database', 'db', 
            'download', 'downloads', 'files', 'images', 'img', 'includes',
            'logs', 'media', 'private', 'secret', 'secure', 'temp', 'tmp',
            'upload', 'uploads', 'var', 'web', 'webroot', 'assets', 'static'
        ]
        
        extensions_to_test = ['.bak', '.backup', '.old', '.tmp', '.temp', '.swp']
        
        try:
            # Test directory listing
            for directory in directories_to_test:
                test_url = urljoin(url, directory + '/')
                try:
                    response = self.session.get(test_url, timeout=10)
                    
                    # Check if directory listing is enabled
                    if response.status_code == 200:
                        # Look for signs of directory listing
                        if any(indicator in response.text.lower() for indicator in 
                              ['index of /', 'directory listing', '<title>directory of', 'parent directory']):
                            self.log_finding("medium", "Directory Listing", 
                                            "Directory listing enabled", 
                                            f"URL: {test_url}")
                            break
                            
                except:
                    continue
            
            # Test for backup files
            parsed_url = urlparse(url)
            path = parsed_url.path
            if path.endswith('/'):
                path = path[:-1]
            
            if path:
                filename = path.split('/')[-1]
                for ext in extensions_to_test:
                    backup_url = urljoin(url, filename + ext)
                    try:
                        response = self.session.get(backup_url, timeout=10)
                        if response.status_code == 200:
                            self.log_finding("medium", "Backup Files", 
                                            "Backup file found", 
                                            f"URL: {backup_url}")
                    except:
                        continue
            
        except Exception as e:
            self.log_finding("info", "Directory Listing", 
                            f"Error during directory listing check: {str(e)}", 
                            f"URL: {url}")

    def check_csrf(self, url):
        """Check for CSRF protection"""
        try:
            response = self.session.get(url)
            soup = BeautifulSoup(response.text, 'html.parser')
            forms = soup.find_all('form')
            
            for form in forms:
                form_action = form.get('action')
                if form_action:
                    form_url = urljoin(url, form_action)
                else:
                    form_url = url
                
                # Check for CSRF tokens
                csrf_tokens = form.find_all('input', {
                    'name': lambda x: x and any(token in x.lower() for token in 
                                              ['csrf', 'token', 'authenticity', '_token'])
                })
                
                if not csrf_tokens:
                    # Check for other CSRF protection methods
                    if not form.find('input', {'name': 'csrfmiddlewaretoken'}):
                        self.log_finding("medium", "CSRF", 
                                        "Missing CSRF protection in form", 
                                        f"URL: {form_url}")
            
        except Exception as e:
            self.log_finding("info", "CSRF", 
                            f"Error during CSRF check: {str(e)}", 
                            f"URL: {url}")

    def check_file_upload(self, url):
        """Check for file upload vulnerabilities"""
        try:
            response = self.session.get(url)
            soup = BeautifulSoup(response.text, 'html.parser')
            forms = soup.find_all('form')
            
            for form in forms:
                # Check if form has file upload
                file_inputs = form.find_all('input', {'type': 'file'})
                if file_inputs:
                    form_action = form.get('action')
                    if form_action:
                        form_url = urljoin(url, form_action)
                    else:
                        form_url = url
                    
                    self.log_finding("info", "File Upload", 
                                    "File upload form found", 
                                    f"URL: {form_url}")
                    
                    # Test file upload (would need actual test files)
                    # This is just detection for now
                    
        except Exception as e:
            self.log_finding("info", "File Upload", 
                            f"Error during file upload check: {str(e)}", 
                            f"URL: {url}")

    def check_component_vulnerabilities(self, url):
        """Check for known vulnerabilities in web components"""
        try:
            response = self.session.get(url)
            
            # Check for common JavaScript libraries with known vulnerabilities
            js_libraries = {
                'jquery': {
                    'versions': {
                        '1.0.0-1.11.3': 'Multiple XSS vulnerabilities',
                        '1.12.0-1.12.4': 'XSS in $.parseHTML',
                        '2.0.0-2.2.4': 'XSS vulnerabilities',
                        '3.0.0-3.4.1': 'XSS in jQuery.htmlPrefilter'
                    }
                },
                'bootstrap': {
                    'versions': {
                        '3.0.0-3.4.1': 'XSS in tooltip and popover',
                        '4.0.0-4.6.0': 'XSS in data-target attribute'
                    }
                },
                'angular': {
                    'versions': {
                        '1.0.0-1.7.9': 'Multiple XSS and sandbox escape vulnerabilities'
                    }
                },
                'react': {
                    'versions': {
                        '0.0.0-16.8.6': 'XSS via dangerouslySetInnerHTML'
                    }
                }
            }
            
            # Check for JavaScript libraries
            soup = BeautifulSoup(response.text, 'html.parser')
            scripts = soup.find_all('script', src=True)
            
            for script in scripts:
                src = script['src']
                for lib_name, lib_info in js_libraries.items():
                    if lib_name in src.lower():
                        # Try to extract version
                        version_match = re.search(r'([0-9]+\.[0-9]+\.[0-9]+)', src)
                        if version_match:
                            version = version_match.group(1)
                            for vuln_versions, description in lib_info['versions'].items():
                                if self._is_version_in_range(version, vuln_versions):
                                    self.log_finding("high", "Component Vulnerability", 
                                                    f"Vulnerable {lib_name} version detected", 
                                                    f"URL: {url}, Library: {lib_name}, Version: {version}, Issue: {description}")
                        
        except Exception as e:
            self.log_finding("info", "Component Vulnerability", 
                            f"Error during component vulnerability check: {str(e)}", 
                            f"URL: {url}")
    
    def _is_version_in_range(self, version, version_range):
        """Check if version is within a range"""
        try:
            current = tuple(map(int, version.split('.')))
            start_str, end_str = version_range.split('-')
            start = tuple(map(int, start_str.split('.')))
            end = tuple(map(int, end_str.split('.')))
            
            return start <= current <= end
        except:
            return False

    def download_docker_bench_security(self):
        """Download Docker Bench Security from GitHub"""
        benchmark_dir = "docker-bench-security"
        if os.path.exists(benchmark_dir):
            self.log_finding("info", "Docker", "Docker Bench Security already exists", None)
            return True
            
        self.log_finding("info", "Docker", "Downloading Docker Bench Security from GitHub", None)
        
        try:
            # Download the zip file
            zip_url = "https://github.com/docker/docker-bench-security/archive/refs/heads/main.zip"
            response = requests.get(zip_url, timeout=30)
            response.raise_for_status()
            
            # Extract the zip file
            with zipfile.ZipFile(io.BytesIO(response.content)) as zip_ref:
                zip_ref.extractall(".")
            
            # Rename directory
            if os.path.exists("docker-bench-security-main"):
                os.rename("docker-bench-security-main", benchmark_dir)
            
            # Make scripts executable (for Linux/Mac)
            if os.name != 'nt':  # Not Windows
                for root, dirs, files in os.walk(benchmark_dir):
                    for file in files:
                        if file.endswith('.sh'):
                            file_path = os.path.join(root, file)
                            os.chmod(file_path, 0o755)
            
            self.log_finding("info", "Docker", "Docker Bench Security downloaded successfully", None)
            return True
            
        except Exception as e:
            self.log_finding("error", "Docker", "Failed to download Docker Bench Security", str(e))
            return False

    def run_docker_benchmark_linux(self):
        """Run Docker security benchmark on Linux with proper privilege escalation"""
        benchmark_dir = "docker-bench-security"
        benchmark_script = os.path.join(benchmark_dir, "docker-bench-security.sh")
        
        if not os.path.exists(benchmark_script):
            self.log_finding("error", "Docker", "Docker Bench Security script not found", benchmark_script)
            return
            
        try:
            # Ask for sudo password
            print("\n[!] Docker benchmark requires sudo privileges")
            sudo_password = getpass.getpass("Enter sudo password: ")
            
            if not sudo_password:
                self.log_finding("warning", "Docker", "Sudo password not provided, running without privileges", None)
                # Run without sudo (limited functionality)
                result = subprocess.run(
                    ['sh', benchmark_script],
                    capture_output=True, text=True, timeout=300
                )
            else:
                # Run with sudo using the provided password
                self.log_finding("info", "Docker", "Running Docker security benchmark with sudo (this may take a while)", None)
                
                # Create a temporary script to run with sudo
                temp_script = "run_benchmark.sh"
                with open(temp_script, 'w') as f:
                    f.write(f'#!/bin/bash\n')
                    f.write(f'cd "{os.path.abspath(benchmark_dir)}"\n')
                    f.write(f'./docker-bench-security.sh\n')
                
                os.chmod(temp_script, 0o755)
                
                # Run with sudo
                result = subprocess.run(
                    ['sudo', '-S', 'sh', temp_script],
                    input=sudo_password + '\n',
                    capture_output=True, text=True, timeout=300
                )
                
                # Clean up
                os.remove(temp_script)
            
            # Parse results in detail
            if result.returncode == 0:
                lines = result.stdout.split('\n')
                
                # Parse detailed results
                current_section = ""
                for line in lines:
                    if line.startswith('#') and 'Benchmark for' in line:
                        current_section = line.strip('# ').strip()
                        continue
                    
                    if '[PASS]' in line:
                        self.docker_benchmark_results.append({
                            "severity": "info",
                            "category": f"Docker {current_section}",
                            "message": "Security check passed",
                            "evidence": line.strip()
                        })
                    elif '[WARN]' in line:
                        self.docker_benchmark_results.append({
                            "severity": "medium",
                            "category": f"Docker {current_section}",
                            "message": "Security warning",
                            "evidence": line.strip()
                        })
                    elif '[INFO]' in line and '[PASS]' not in line:
                        self.docker_benchmark_results.append({
                            "severity": "info",
                            "category": f"Docker {current_section}",
                            "message": "Information",
                            "evidence": line.strip()
                        })
                    elif '[NOTE]' in line:
                        self.docker_benchmark_results.append({
                            "severity": "info",
                            "category": f"Docker {current_section}",
                            "message": "Note",
                            "evidence": line.strip()
                        })
                
                # Add all Docker benchmark results to findings
                self.findings.extend(self.docker_benchmark_results)
                
                self.log_finding("info", "Docker", "Docker security benchmark completed successfully", 
                                f"Found {len([l for l in lines if '[WARN]' in l])} warnings")
                
            else:
                self.log_finding("error", "Docker", 
                                "Docker benchmark failed", 
                                result.stderr)
                
        except subprocess.TimeoutExpired:
            self.log_finding("error", "Docker", "Docker benchmark timed out", None)
        except Exception as e:
            self.log_finding("error", "Docker", 
                            "Error running Docker benchmark", str(e))

    def run_docker_benchmark_windows(self):
        """Run Docker security checks on Windows"""
        try:
            self.log_finding("info", "Docker", "Running Docker security checks on Windows", None)
            
            # Run comprehensive Docker security checks using PowerShell
            commands = [
                "docker version --format json",
                "docker info --format json",
                "docker ps --all --no-trunc --format json",
                "docker images --all --format json",
                "docker network ls --format json",
                "docker volume ls --format json",
                "docker system info --format json",
                "docker stats --no-stream",
                "docker container top $(docker ps -q)",
                "docker scan version"
            ]
            
            for cmd in commands:
                try:
                    result = subprocess.run(["powershell", "-Command", cmd], 
                                          capture_output=True, text=True, timeout=30)
                    if result.returncode == 0:
                        # Truncate very long output
                        output = result.stdout
                        if len(output) > 1000:
                            output = output[:1000] + "... [truncated]"
                        
                        self.docker_benchmark_results.append({
                            "severity": "info",
                            "category": "Docker",
                            "message": f"Command executed: {cmd}",
                            "evidence": output
                        })
                    else:
                        self.docker_benchmark_results.append({
                            "severity": "warning",
                            "category": "Docker",
                            "message": f"Command failed: {cmd}",
                            "evidence": result.stderr
                        })
                except subprocess.TimeoutExpired:
                    self.docker_benchmark_results.append({
                        "severity": "warning",
                        "category": "Docker",
                        "message": f"Command timed out: {cmd}",
                        "evidence": None
                    })
                except Exception as e:
                    self.docker_benchmark_results.append({
                        "severity": "warning",
                        "category": "Docker",
                        "message": f"Error running command: {cmd}",
                        "evidence": str(e)
                    })
            
            # Check for common Docker security issues
            security_checks = [
                ("Check for exposed Docker socket", "Test-Path /var/run/docker.sock"),
                ("Check Docker daemon configuration", "docker info | Select-String -Pattern 'TLS|insecure'"),
                ("Check for privileged containers", "docker ps --format '{{.Names}}: {{.HostConfig.Privileged}}' | Select-String 'true'"),
                ("Check container capabilities", "docker ps --format '{{.Names}}' | ForEach { docker inspect $_ --format '{{.HostConfig.CapAdd}}' }"),
            ]
            
            for check_name, check_cmd in security_checks:
                try:
                    result = subprocess.run(["powershell", "-Command", check_cmd], 
                                          capture_output=True, text=True, timeout=15)
                    if result.returncode == 0 and result.stdout.strip():
                        self.docker_benchmark_results.append({
                            "severity": "medium",
                            "category": "Docker Security",
                            "message": f"Potential security issue: {check_name}",
                            "evidence": result.stdout.strip()
                        })
                except:
                    continue
            
            # Add all Docker benchmark results to findings
            self.findings.extend(self.docker_benchmark_results)
            
            self.log_finding("info", "Docker", "Windows Docker security checks completed", 
                            "Manual review recommended for comprehensive assessment")
            
        except Exception as e:
            self.log_finding("error", "Docker", "Error running Windows Docker checks", str(e))

    def run_docker_benchmark(self):
        """Run Docker security benchmark based on OS"""
        print("\n[+] Checking Docker security...")
        
        # Check if Docker is installed
        try:
            result = subprocess.run(['docker', '--version'], 
                                  capture_output=True, text=True, timeout=10)
            if result.returncode != 0:
                self.log_finding("info", "Docker", "Docker not found or not running", None)
                return
        except (subprocess.TimeoutExpired, FileNotFoundError):
            self.log_finding("info", "Docker", "Docker not found or not running", None)
            return
        
        # Download Docker Bench Security if not present
        if not self.download_docker_bench_security():
            self.log_finding("warning", "Docker", "Using basic Docker security checks", None)
        
        # Run appropriate benchmark based on OS
        if os.name == 'nt':  # Windows
            self.run_docker_benchmark_windows()
        else:  # Linux/Mac
            self.run_docker_benchmark_linux()

    def run_scan(self):
        """Run the complete security scan"""
        print(f"[*] Starting comprehensive security scan of {self.target_url}")
        
        # Discover all URLs
        all_urls = self.discover_urls()
        
        # Check for login forms
        login_forms = self.check_login_forms(all_urls)
        
        # If login forms found, prompt for credentials
        if login_forms and not self.auth_credentials:
            print("[*] Login forms detected. Would you like to provide credentials for white-box testing?")
            choice = input("Enter 'y' to provide credentials or any other key to skip: ")
            if choice.lower() == 'y':
                username = input("Enter username: ")
                password = getpass.getpass("Enter password: ")
                self.set_auth_credentials(username, password)
        
        # Perform white-box testing if credentials provided
        if self.auth_credentials:
            self.white_box_testing(login_forms)
        
        # Test all discovered URLs for vulnerabilities
        for url in all_urls:
            print(f"[*] Testing URL: {url}")
            
            # Run various security tests
            self.check_server_info(url)
            self.check_security_headers(url)
            self.check_ssl_tls(url)
            self.check_clickjacking(url)
            self.check_cors(url)
            self.check_js_ip_exposure(url)
            self.check_xss(url)
            self.check_sql_injection(url)
            self.check_directory_listing(url)
            self.check_csrf(url)
            self.check_file_upload(url)
            self.check_component_vulnerabilities(url)
        
        # Only run Docker benchmark if target is localhost
        if 'localhost' in self.target_url or '127.0.0.1' in self.target_url:
            self.run_docker_benchmark()
        
        print(f"[*] Security scan completed. Found {len(self.findings)} issues.")
        return self.findings

    def generate_csv_report(self, findings, filename):
        """Generate CSV report from findings"""
        try:
            with open(filename, 'w', newline='', encoding='utf-8') as csvfile:
                fieldnames = ['Severity', 'Category', 'Message', 'Evidence']
                writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
                
                writer.writeheader()
                for finding in findings:
                    # Truncate very long evidence
                    evidence = finding['evidence']
                    if evidence and len(evidence) > 1000:
                        evidence = evidence[:1000] + "... [truncated]"
                    
                    writer.writerow({
                        'Severity': finding['severity'],
                        'Category': finding['category'],
                        'Message': finding['message'],
                        'Evidence': evidence or ''
                    })
            
            print(f"CSV report generated: {filename}")
        except Exception as e:
            print(f"Error generating CSV report: {e}")

    def generate_text_report(self, findings, filename):
        """Generate text report"""
        with open(filename, 'w') as f:
            f.write("SECURITY ASSESSMENT REPORT\n")
            f.write("=" * 50 + "\n\n")
            
            f.write("SCAN SUMMARY\n")
            f.write("-" * 20 + "\n")
            f.write(f"Target URL: {self.target_url}\n")
            f.write(f"Scan Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write(f"Total Findings: {len(findings)}\n")
            f.write(f"High Severity: {len([f for f in findings if f['severity'] == 'high'])}\n")
            f.write(f"Medium Severity: {len([f for f in findings if f['severity'] == 'medium'])}\n")
            f.write(f"Low Severity: {len([f for f in findings if f['severity'] == 'low'])}\n")
            f.write(f"Informational: {len([f for f in findings if f['severity'] == 'info'])}\n\n")
            
            f.write("DETAILED FINDINGS\n")
            f.write("-" * 20 + "\n\n")
            
            # Group by severity
            severity_order = ['high', 'medium', 'low', 'info']
            findings_by_severity = {severity: [] for severity in severity_order}
            
            for finding in findings:
                findings_by_severity[finding['severity']].append(finding)
            
            for severity in severity_order:
                severity_findings = findings_by_severity[severity]
                if not severity_findings:
                    continue
                
                f.write(f"{severity.upper()} SEVERITY FINDINGS ({len(severity_findings)})\n")
                f.write("-" * 10 + "\n")
                
                for i, finding in enumerate(severity_findings, 1):
                    f.write(f"Finding {i}:\n")
                    f.write(f"  Category: {finding['category']}\n")
                    f.write(f"  Severity: {finding['severity']}\n")
                    f.write(f"  Message: {finding['message']}\n")
                    f.write(f"  Evidence: {finding['evidence'] or 'No specific evidence'}\n\n")
            
            f.write("SECURITY RECOMMENDATIONS\n")
            f.write("-" * 25 + "\n")
            
            recommendations = [
                ["High", "Immediately address critical vulnerabilities like SQL injection, XSS, and authentication bypass"],
                ["High", "Implement proper input validation and parameterized queries"],
                ["High", "Ensure all authentication mechanisms are secure and use strong password policies"],
                ["Medium", "Implement security headers (CSP, HSTS, X-Frame-Options, etc.)"],
                ["Medium", "Fix directory listing and information disclosure issues"],
                ["Medium", "Implement CSRF protection for all state-changing operations"],
                ["Low", "Remove unnecessary server information from headers"],
                ["Low", "Ensure proper error handling without exposing sensitive information"],
                ["Info", "Regularly update all components and dependencies"],
                ["Info", "Implement a Web Application Firewall (WAF)"],
                ["Info", "Conduct regular security assessments and penetration testing"]
            ]
            
            for priority, recommendation in recommendations:
                f.write(f"[{priority}] {recommendation}\n")

from config import URLS

def main():
    # """Main function"""
    # if len(sys.argv) < 2:
    #     print("Usage: python security_scanner.py <target_url> [--output <format>]")
    #     print("Formats: csv, text (default: csv)")
    #     sys.exit(1)
    
    # target_url = sys.argv[1]
    for target_url in URLS:
        output_format = "csv"
        
        if len(sys.argv) > 2 and sys.argv[2] == "--output":
            if len(sys.argv) > 3:
                output_format = sys.argv[3].lower()
                if output_format not in ["csv", "text"]:
                    print("Invalid output format. Using CSV.")
                    output_format = "csv"
        
        # Validate URL
        if not target_url.startswith(('http://', 'https://')):
            target_url = 'https://' + target_url
        
        try:
            # Create scanner instance
            scanner = AdvancedSecurityScanner(target_url)
            
            # Run the scan
            findings = scanner.run_scan()
            
            # Generate report
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            
            if output_format == "text":
                filename = f"security_report_{timestamp}.txt"
                scanner.generate_text_report(findings, filename)
            else:
                filename = f"security_report_{timestamp}.csv"
                scanner.generate_csv_report(findings, filename)
            
            print(f"[*] Scan completed. Report saved as: {filename}")
            
        except KeyboardInterrupt:
            print("\n[*] Scan interrupted by user")
            sys.exit(1)
        except Exception as e:
            print(f"[!] Error during scan: {e}")
            continue
    sys.exit(1)

if __name__ == "__main__":
    main()