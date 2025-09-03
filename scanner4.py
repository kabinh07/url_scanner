#!/usr/bin/env python3
"""
Comprehensive Security Scanner with Docker Benchmarking
Performs web application security checks and Docker container security assessment
Works on both Windows and Linux systems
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
import platform
import getpass
from datetime import datetime
from urllib.parse import urljoin, urlparse, quote
from bs4 import BeautifulSoup
import dns.resolver

# Disable warnings
warnings.filterwarnings('ignore')
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

def install_dependencies():
    """Install required Python packages"""
    required_packages = [
        'requests', 'beautifulsoup4', 'dnspython', 'urllib3'
    ]
    
    print("Installing required dependencies...")
    for package in required_packages:
        try:
            importlib.import_module(package.replace('-', '_'))
        except ImportError:
            print(f"Installing {package}...")
            subprocess.check_call([sys.executable, '-m', 'pip', 'install', package])
    
    print("All dependencies installed successfully!")

# Install dependencies before proceeding
install_dependencies()

class ComprehensiveSecurityScanner:
    def __init__(self, target_url):
        self.target_url = target_url
        self.session = requests.Session()
        self.session.verify = False
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36'
        })
        self.findings = []
        self.discovered_urls = set()
        self.os_platform = platform.system().lower()
        self.authenticated = False
        self.docker_available = False
    
    def log_finding(self, severity, category, message, evidence=None, url=None):
        """Log security findings with consistent formatting"""
        finding = {
            "severity": severity,
            "category": category,
            "message": message,
            "evidence": evidence,
            "url": url or self.target_url,
            "timestamp": datetime.now().isoformat()
        }
        self.findings.append(finding)
        print(f"[{severity.upper()}] {category}: {message}")
        if evidence:
            print(f"   Evidence: {evidence}")
    
    def check_docker_availability(self):
        """Check if Docker is available and running"""
        print("\n[+] Checking Docker availability...")
        try:
            if self.os_platform == 'windows':
                result = subprocess.run(['docker', '--version'], 
                                      capture_output=True, text=True, timeout=10, shell=True)
            else:
                result = subprocess.run(['docker', '--version'], 
                                      capture_output=True, text=True, timeout=10)
            
            if result.returncode == 0:
                self.docker_available = True
                self.log_finding("info", "Docker", "Docker is available", result.stdout.strip())
                return True
            else:
                self.log_finding("info", "Docker", "Docker not found", None)
                return False
        except (subprocess.TimeoutExpired, FileNotFoundError):
            self.log_finding("info", "Docker", "Docker not found", None)
            return False
    
    def run_docker_security_checks(self):
        """Run comprehensive Docker security checks"""
        if not self.docker_available:
            self.log_finding("info", "Docker", "Skipping Docker security checks (Docker not available)", None)
            return
        
        print("\n[+] Running comprehensive Docker security checks...")
        
        # Check running containers
        self.check_running_containers()
        
        # Check container privileges
        self.check_container_privileges()
        
        # Check AppArmor/SELinux status
        self.check_apparmor_selinux()
        
        # Check container health status
        self.check_container_health()
        
        # Check exposed ports
        self.check_exposed_ports()
        
        # Check container configurations
        self.check_container_configs()
        
        # Check Docker daemon security
        self.check_docker_daemon_security()
        
        # Run full Docker benchmark
        self.run_docker_benchmark()
    
    def check_running_containers(self):
        """Check currently running containers"""
        try:
            result = subprocess.run(['docker', 'ps', '--format', '{{.Names}}|{{.Image}}|{{.Status}}|{{.Ports}}'], 
                                  capture_output=True, text=True, timeout=30)
            
            if result.returncode == 0 and result.stdout.strip():
                containers = result.stdout.strip().split('\n')
                self.log_finding("info", "Docker", f"Found {len(containers)} running containers", None)
                
                for container in containers:
                    if container.strip():
                        parts = container.split('|')
                        if len(parts) >= 4:
                            name, image, status, ports = parts
                            self.log_finding("info", "Docker", f"Container: {name}", f"Image: {image}, Status: {status}, Ports: {ports}")
            else:
                self.log_finding("info", "Docker", "No running containers found", None)
                
        except Exception as e:
            self.log_finding("error", "Docker", f"Error checking running containers: {str(e)}", None)
    
    def check_container_privileges(self):
        """Check container privilege levels"""
        try:
            result = subprocess.run(['docker', 'ps', '--format', '{{.Names}}|{{.Image}}'], 
                                  capture_output=True, text=True, timeout=30)
            
            if result.returncode == 0 and result.stdout.strip():
                containers = result.stdout.strip().split('\n')
                
                for container in containers:
                    if container.strip():
                        parts = container.split('|')
                        if len(parts) >= 2:
                            name, image = parts
                            
                            # Check if container is running as root
                            inspect_result = subprocess.run(['docker', 'inspect', '--format', '{{.State.Running}}|{{.Config.User}}|{{.HostConfig.Privileged}}', name], 
                                                          capture_output=True, text=True, timeout=30)
                            
                            if inspect_result.returncode == 0:
                                inspect_parts = inspect_result.stdout.strip().split('|')
                                if len(inspect_parts) >= 3:
                                    running, user, privileged = inspect_parts
                                    
                                    if running.lower() == 'true':
                                        # Check for root user
                                        if user == '' or user == '0' or user == 'root':
                                            self.log_finding("high", "Docker", 
                                                           f"Container running as root: {name}", 
                                                           f"User: {user if user else 'default (root)'}")
                                        
                                        # Check for privileged mode
                                        if privileged.lower() == 'true':
                                            self.log_finding("high", "Docker", 
                                                           f"Container running in privileged mode: {name}", 
                                                           "Privileged containers have extensive host access")
                                        
                                        # Check capabilities
                                        caps_result = subprocess.run(['docker', 'inspect', '--format', '{{.HostConfig.CapAdd}}', name], 
                                                                   capture_output=True, text=True, timeout=30)
                                        if caps_result.returncode == 0 and caps_result.stdout.strip() != '<nil>':
                                            self.log_finding("medium", "Docker", 
                                                           f"Container with added capabilities: {name}", 
                                                           f"Capabilities: {caps_result.stdout.strip()}")
                
        except Exception as e:
            self.log_finding("error", "Docker", f"Error checking container privileges: {str(e)}", None)
    
    def check_apparmor_selinux(self):
        """Check AppArmor and SELinux status"""
        try:
            # Check AppArmor status (Linux only)
            if self.os_platform != 'windows':
                try:
                    apparmor_result = subprocess.run(['aa-status'], 
                                                   capture_output=True, text=True, timeout=30)
                    if apparmor_result.returncode == 0:
                        self.log_finding("info", "Docker", "AppArmor is available", apparmor_result.stdout.strip())
                    else:
                        self.log_finding("info", "Docker", "AppArmor not available or not running", None)
                except (FileNotFoundError, subprocess.TimeoutExpired):
                    self.log_finding("info", "Docker", "AppArmor not available", None)
                
                # Check SELinux status
                try:
                    selinux_result = subprocess.run(['sestatus'], 
                                                  capture_output=True, text=True, timeout=30)
                    if selinux_result.returncode == 0:
                        self.log_finding("info", "Docker", "SELinux status", selinux_result.stdout.strip())
                except (FileNotFoundError, subprocess.TimeoutExpired):
                    self.log_finding("info", "Docker", "SELinux not available", None)
            
            # Check container security profiles
            result = subprocess.run(['docker', 'ps', '--format', '{{.Names}}'], 
                                  capture_output=True, text=True, timeout=30)
            
            if result.returncode == 0 and result.stdout.strip():
                containers = result.stdout.strip().split('\n')
                
                for container in containers:
                    if container.strip():
                        # Check security options
                        secopts_result = subprocess.run(['docker', 'inspect', '--format', '{{.HostConfig.SecurityOpt}}', container], 
                                                      capture_output=True, text=True, timeout=30)
                        
                        if secopts_result.returncode == 0:
                            secopts = secopts_result.stdout.strip()
                            if secopts != '<nil>' and secopts != '[]':
                                self.log_finding("info", "Docker", 
                                               f"Container security options: {container}", 
                                               f"Options: {secopts}")
                            else:
                                self.log_finding("medium", "Docker", 
                                               f"Container without security options: {container}", 
                                               "Consider adding security profiles like AppArmor or SELinux")
                
        except Exception as e:
            self.log_finding("error", "Docker", f"Error checking AppArmor/SELinux: {str(e)}", None)
    
    def check_container_health(self):
        """Check container health status"""
        try:
            result = subprocess.run(['docker', 'ps', '--format', '{{.Names}}|{{.Status}}'], 
                                  capture_output=True, text=True, timeout=30)
            
            if result.returncode == 0 and result.stdout.strip():
                containers = result.stdout.strip().split('\n')
                
                for container in containers:
                    if container.strip():
                        parts = container.split('|')
                        if len(parts) >= 2:
                            name, status = parts
                            
                            # Check for unhealthy status
                            if 'unhealthy' in status.lower():
                                self.log_finding("high", "Docker", 
                                               f"Container is unhealthy: {name}", 
                                               f"Status: {status}")
                            
                            # Check for restarting status
                            if 'restarting' in status.lower():
                                self.log_finding("medium", "Docker", 
                                               f"Container is restarting: {name}", 
                                               f"Status: {status}")
                            
                            # Check healthcheck configuration
                            healthcheck_result = subprocess.run(['docker', 'inspect', '--format', '{{.Config.Healthcheck}}', name], 
                                                             capture_output=True, text=True, timeout=30)
                            
                            if healthcheck_result.returncode == 0:
                                healthcheck = healthcheck_result.stdout.strip()
                                if healthcheck == '<nil>':
                                    self.log_finding("medium", "Docker", 
                                                   f"Container without health check: {name}", 
                                                   "Consider adding health checks for better monitoring")
                
        except Exception as e:
            self.log_finding("error", "Docker", f"Error checking container health: {str(e)}", None)
    
    def check_exposed_ports(self):
        """Check exposed ports and network configuration"""
        try:
            result = subprocess.run(['docker', 'ps', '--format', '{{.Names}}|{{.Ports}}'], 
                                  capture_output=True, text=True, timeout=30)
            
            if result.returncode == 0 and result.stdout.strip():
                containers = result.stdout.strip().split('\n')
                
                for container in containers:
                    if container.strip():
                        parts = container.split('|')
                        if len(parts) >= 2:
                            name, ports = parts
                            
                            if ports and ports != '':
                                # Check for exposed ports
                                exposed_ports = re.findall(r'(\d+)->', ports)
                                if exposed_ports:
                                    self.log_finding("info", "Docker", 
                                                   f"Container with exposed ports: {name}", 
                                                   f"Ports: {', '.join(exposed_ports)}")
                                    
                                    # Check if sensitive ports are exposed
                                    sensitive_ports = ['22', '21', '23', '25', '53', '80', '443', '3306', '5432', '27017', '6379']
                                    exposed_sensitive = [port for port in exposed_ports if port in sensitive_ports]
                                    if exposed_sensitive:
                                        self.log_finding("medium", "Docker", 
                                                       f"Container exposing sensitive ports: {name}", 
                                                       f"Sensitive ports: {', '.join(exposed_sensitive)}")
                
        except Exception as e:
            self.log_finding("error", "Docker", f"Error checking exposed ports: {str(e)}", None)
    
    def check_container_configs(self):
        """Check container configurations for security issues"""
        try:
            result = subprocess.run(['docker', 'ps', '--format', '{{.Names}}'], 
                                  capture_output=True, text=True, timeout=30)
            
            if result.returncode == 0 and result.stdout.strip():
                containers = result.stdout.strip().split('\n')
                
                for container in containers:
                    if container.strip():
                        # Check read-only root filesystem
                        ro_result = subprocess.run(['docker', 'inspect', '--format', '{{.HostConfig.ReadonlyRootfs}}', container], 
                                                 capture_output=True, text=True, timeout=30)
                        
                        if ro_result.returncode == 0 and ro_result.stdout.strip().lower() != 'true':
                            self.log_finding("medium", "Docker", 
                                           f"Container without read-only root filesystem: {container}", 
                                           "Consider using read-only root filesystem for better security")
                        
                        # Check PID mode
                        pid_result = subprocess.run(['docker', 'inspect', '--format', '{{.HostConfig.PidMode}}', container], 
                                                  capture_output=True, text=True, timeout=30)
                        
                        if pid_result.returncode == 0 and pid_result.stdout.strip() == 'host':
                            self.log_finding("high", "Docker", 
                                           f"Container using host PID namespace: {container}", 
                                           "Host PID namespace allows container to see all processes on host")
                        
                        # Check network mode
                        net_result = subprocess.run(['docker', 'inspect', '--format', '{{.HostConfig.NetworkMode}}', container], 
                                                  capture_output=True, text=True, timeout=30)
                        
                        if net_result.returncode == 0 and net_result.stdout.strip() == 'host':
                            self.log_finding("high", "Docker", 
                                           f"Container using host network: {container}", 
                                           "Host network mode removes network isolation")
                
        except Exception as e:
            self.log_finding("error", "Docker", f"Error checking container configs: {str(e)}", None)
    
    def check_docker_daemon_security(self):
        """Check Docker daemon security configuration"""
        try:
            # Check Docker daemon configuration
            if self.os_platform != 'windows':
                # Check if Docker daemon is running with TLS
                ps_result = subprocess.run(['ps', 'aux'], capture_output=True, text=True, timeout=30)
                if ps_result.returncode == 0:
                    docker_lines = [line for line in ps_result.stdout.split('\n') if 'dockerd' in line or 'docker daemon' in line]
                    for line in docker_lines:
                        if '--tlsverify' in line:
                            self.log_finding("info", "Docker", "Docker daemon using TLS verification", None)
                        else:
                            self.log_finding("medium", "Docker", "Docker daemon not using TLS verification", 
                                           "Consider enabling TLS for secure remote access")
                
                # Check Docker socket permissions
                if os.path.exists('/var/run/docker.sock'):
                    sock_stat = os.stat('/var/run/docker.sock')
                    if sock_stat.st_mode & 0o777 != 0o660:
                        self.log_finding("high", "Docker", "Docker socket has insecure permissions", 
                                       f"Current permissions: {oct(sock_stat.st_mode & 0o777)}")
                
        except Exception as e:
            self.log_finding("error", "Docker", f"Error checking Docker daemon security: {str(e)}", None)
    
    def run_docker_benchmark(self):
        """Run Docker security benchmark"""
        print("\n[+] Running Docker security benchmark...")
        
        # Only run if target is localhost
        if 'localhost' not in self.target_url and '127.0.0.1' not in self.target_url:
            self.log_finding("info", "Docker", "Skipping Docker benchmark (not localhost)", None)
            return
        
        # Check if benchmark script exists
        benchmark_script = "docker-bench-security.sh"
        benchmark_path = os.path.join(os.getcwd(), benchmark_script)
        
        if not os.path.exists(benchmark_path):
            self.log_finding("info", "Docker", "Downloading docker-bench-security script", None)
            try:
                benchmark_url = "https://raw.githubusercontent.com/docker/docker-bench-security/master/docker-bench-security.sh"
                response = requests.get(benchmark_url, timeout=30)
                if response.status_code == 200:
                    with open(benchmark_path, 'w', encoding='utf-8') as f:
                        f.write(response.text)
                    
                    # Make it executable on Linux/Mac
                    if self.os_platform != 'windows':
                        subprocess.run(['chmod', '+x', benchmark_path], check=True)
                    
                    self.log_finding("info", "Docker", "Docker benchmark script downloaded successfully", None)
                else:
                    self.log_finding("error", "Docker", "Failed to download benchmark script", None)
                    return
            except Exception as e:
                self.log_finding("error", "Docker", f"Failed to download benchmark script: {str(e)}", None)
                return
        
        # Run the benchmark
        try:
            if self.os_platform == 'windows':
                # On Windows, use WSL to run the benchmark
                try:
                    # Convert Windows path to WSL path
                    wsl_path = benchmark_path.replace('\\', '/').replace(':', '').lower()
                    drive_letter = wsl_path[0]
                    wsl_path = f"/mnt/{drive_letter}{wsl_path[2:]}"
                    
                    result = subprocess.run(['wsl', 'bash', wsl_path],
                                          capture_output=True, text=True, timeout=300)
                except (FileNotFoundError, subprocess.TimeoutExpired):
                    self.log_finding("error", "Docker", "Cannot run Docker benchmark on Windows", "Make sure WSL is available")
                    return
            else:
                # On Linux/Mac, run directly
                try:
                    result = subprocess.run(['sudo', benchmark_path],
                                          capture_output=True, text=True, timeout=300)
                except (subprocess.TimeoutExpired, PermissionError):
                    # Try without sudo
                    try:
                        result = subprocess.run([benchmark_path],
                                              capture_output=True, text=True, timeout=300)
                    except subprocess.TimeoutExpired:
                        self.log_finding("error", "Docker", "Docker benchmark timed out", None)
                        return
            
            # Parse results
            if result.returncode == 0:
                lines = result.stdout.split('\n')
                
                # Extract results
                pass_results = [line for line in lines if '[PASS]' in line]
                warn_results = [line for line in lines if '[WARN]' in line]
                info_results = [line for line in lines if '[INFO]' in line]
                
                # Log results
                for pass_line in pass_results[:5]:
                    self.log_finding("info", "Docker Benchmark", "Check passed", pass_line.strip())
                
                for warn in warn_results:
                    self.log_finding("medium", "Docker Benchmark", "Security issue found", warn.strip())
                
                for info in info_results[:3]:
                    self.log_finding("info", "Docker Benchmark", "Information", info.strip())
                
                # Save full results
                timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
                benchmark_file = f"docker_benchmark_{timestamp}.log"
                with open(benchmark_file, 'w', encoding='utf-8') as f:
                    f.write(result.stdout)
                
                self.log_finding("info", "Docker", f"Full benchmark results saved to {benchmark_file}", None)
                
            else:
                self.log_finding("error", "Docker", "Docker benchmark failed", result.stderr)
                
        except Exception as e:
            self.log_finding("error", "Docker", f"Error running Docker benchmark: {str(e)}", None)

    def crawl_urls(self):
        """Crawl the application to discover URLs"""
        print("\n[+] Crawling application to discover URLs...")
        try:
            response = self.session.get(self.target_url)
            soup = BeautifulSoup(response.text, 'html.parser')
            
            # Add the base URL
            self.discovered_urls.add(self.target_url)
            
            # Find all links
            for link in soup.find_all('a', href=True):
                href = link['href']
                if href.startswith(('http://', 'https://')):
                    full_url = href
                elif href.startswith('/'):
                    full_url = urljoin(self.target_url, href)
                elif href.startswith('#'):
                    continue
                else:
                    full_url = urljoin(self.target_url, href)
                
                if urlparse(full_url).netloc == urlparse(self.target_url).netloc:
                    self.discovered_urls.add(full_url)
            
            # Find all forms
            for form in soup.find_all('form', action=True):
                action = form['action']
                if action.startswith(('http://', 'https://')):
                    full_url = action
                elif action.startswith('/'):
                    full_url = urljoin(self.target_url, action)
                else:
                    full_url = urljoin(self.target_url, action)
                
                if urlparse(full_url).netloc == urlparse(self.target_url).netloc:
                    self.discovered_urls.add(full_url)
            
            print(f"Discovered {len(self.discovered_urls)} URLs")
            
        except Exception as e:
            self.log_finding("info", "Crawling", f"Error during crawling: {str(e)}")

    def check_login_forms(self):
        """Check if login forms exist and prompt for credentials"""
        print("\n[+] Checking for login forms...")
        login_forms_found = []
        
        try:
            for url in list(self.discovered_urls):
                try:
                    response = self.session.get(url, timeout=10)
                    soup = BeautifulSoup(response.text, 'html.parser')
                    
                    # Look for login forms
                    for form in soup.find_all('form'):
                        # Check if form has password field
                        if form.find('input', {'type': 'password'}):
                            login_forms_found.append({
                                'url': url,
                                'form': form
                            })
                
                except Exception as e:
                    continue
        
        except Exception as e:
            self.log_finding("info", "Login Forms", f"Error checking login forms: {str(e)}")
        
        # If login forms found, prompt for credentials
        if login_forms_found:
            print(f"\nFound {len(login_forms_found)} login form(s)")
            response = input("Do you want to provide credentials for authentication? (y/n): ")
            if response.lower() == 'y':
                username = input("Username: ")
                password = getpass.getpass("Password: ")
                
                # Try to login to each form
                for login_info in login_forms_found:
                    form = login_info['form']
                    url = login_info['url']
                    
                    form_action = form.get('action')
                    if form_action:
                        form_url = urljoin(url, form_action)
                    else:
                        form_url = url
                    
                    form_method = form.get('method', 'post').lower()
                    inputs = form.find_all('input')
                    form_data = {}
                    
                    for input_field in inputs:
                        name = input_field.get('name')
                        if name:
                            input_type = input_field.get('type', 'text')
                            if input_type == 'password':
                                form_data[name] = password
                            elif input_type == 'text' and 'user' in name.lower():
                                form_data[name] = username
                            else:
                                # Set default values for other fields
                                form_data[name] = input_field.get('value', '')
                    
                    try:
                        if form_method == 'post':
                            login_response = self.session.post(form_url, data=form_data)
                        else:
                            login_response = self.session.get(form_url, params=form_data)
                        
                        if login_response.status_code == 200:
                            print(f"Login attempt completed for {form_url}")
                            # Update session with authenticated cookies
                            self.session.cookies.update(login_response.cookies)
                            self.authenticated = True
                    except Exception as e:
                        print(f"Error during login to {form_url}: {e}")
        else:
            print("No login forms found")

    def check_js_ip_exposure(self):
        """Check for IP addresses in JavaScript files and source code"""
        print("\n[+] Checking for IP exposure in JavaScript and source code...")
        for url in self.discovered_urls:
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
                
            except Exception as e:
                self.log_finding("info", "JS IP Exposure", f"Error during check: {str(e)}", url=url)
    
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
                            f"IPs: {', '.join(set(filtered_ipv4))}", url)
        
        if ipv6_matches:
            self.log_finding("medium", "IP Exposure", 
                            f"Found IPv6 addresses in {context}", 
                            f"IPs: {', '.join(set(ipv6_matches))}", url)

    def check_xss(self):
        """Test for XSS vulnerabilities"""
        print("\n[+] Testing for XSS vulnerabilities...")
        
        # Common XSS payloads
        xss_payloads = [
            "<script>alert('XSS')</script>",
            "<img src=x onerror=alert('XSS')>",
            "<svg onload=alert('XSS')>",
            "javascript:alert('XSS')",
            "\" onload=\"alert('XSS')\"",
            "' onload=\"alert('XSS')\"",
        ]
        
        for url in self.discovered_urls:
            try:
                response = self.session.get(url)
                soup = BeautifulSoup(response.text, 'html.parser')
                forms = soup.find_all('form')
                
                # Test URL parameters
                parsed_url = urlparse(url)
                query_params = {}
                if parsed_url.query:
                    for param in parsed_url.query.split('&'):
                        if '=' in param:
                            key, value = param.split('=', 1)
                            query_params[key] = value
                
                # Add test parameters if none exist
                if not query_params:
                    query_params['test'] = 'test'
                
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
                                            f"Payload: {payload}", url)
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
                                                f"Payload: {payload}", form_url)
                                break
                        except:
                            continue
                    
            except Exception as e:
                self.log_finding("info", "XSS", f"Error during XSS testing: {str(e)}", url=url)

    def check_sql_injection(self):
        """Test for SQL injection vulnerabilities"""
        print("\n[+] Testing for SQL injection vulnerabilities...")
        
        # Common SQLi payloads for various databases
        sql_payloads = [
            # Generic payloads
            "' OR '1'='1'--",
            "' OR '1'='1'/*",
            "admin'--",
            
            # PostgreSQL specific
            "' OR 1=1--",
            "' UNION SELECT NULL, version()--",
            
            # MySQL specific
            "' OR 1=1#",
            "' UNION SELECT NULL, @@version#",
            
            # MSSQL specific
            "' OR 1=1--",
            "' UNION SELECT NULL, @@version--",
            
            # Oracle specific
            "' OR 1=1--",
            "' UNION SELECT NULL, banner FROM v$version--",
            
            # Time-based payloads
            "' AND (SELECT sleep(5))--",
            "' OR (SELECT count(*) FROM generate_series(1,10000000))--",
        ]
        
        for url in self.discovered_urls:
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
                
                for payload in sql_payloads:
                    test_params = {}
                    for param in query_params:
                        test_params[param] = payload
                    
                    try:
                        start_time = datetime.now()
                        test_response = self.session.get(url, params=test_params, timeout=15)
                        response_time = (datetime.now() - start_time).total_seconds()
                        
                        # Check for common SQL error messages
                        error_patterns = [
                            "sql", "syntax", "mysql", "ora-", "postgresql", 
                            "microsoft odbc", "syntax error", "mysql_fetch",
                            "postgres", "oracle", "sqlserver", "database"
                        ]
                        
                        content_lower = test_response.text.lower()
                        for pattern in error_patterns:
                            if pattern in content_lower:
                                self.log_finding("high", "SQL Injection", 
                                                "Possible SQL injection vulnerability", 
                                                f"Payload: {payload}, Error: {pattern}", url)
                                break
                        
                        # Check for time-based SQLi
                        if response_time > 5:
                            self.log_finding("high", "SQL Injection", 
                                            "Possible time-based SQL injection", 
                                            f"Payload: {payload}, Response time: {response_time}s", url)
                            
                    except requests.exceptions.Timeout:
                        self.log_finding("high", "SQL Injection", 
                                        "Possible time-based SQL injection (timeout)", 
                                        f"Payload: {payload}", url)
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
                                                    f"Payload: {payload}, Error: {pattern}", form_url)
                                    break
                            
                            # Check for time-based SQLi
                            if response_time > 5:
                                self.log_finding("high", "SQL Injection", 
                                                "Possible time-based SQL injection in form", 
                                                f"Payload: {payload}, Response time: {response_time}s", form_url)
                                
                        except requests.exceptions.Timeout:
                            self.log_finding("high", "SQL Injection", 
                                            "Possible time-based SQL injection in form (timeout)", 
                                            f"Payload: {payload}", form_url)
                        except Exception as e:
                            continue
                    
            except Exception as e:
                self.log_finding("info", "SQL Injection", f"Error during SQLi testing: {str(e)}", url=url)

    def check_ssl_tls(self):
        """Check SSL/TLS configuration and certificate details"""
        print("\n[+] Checking SSL/TLS configuration...")
        https_urls = [url for url in self.discovered_urls if url.startswith('https://')]
        
        for url in https_urls:
            try:
                hostname = urlparse(url).hostname
                port = urlparse(url).port or 443
                
                context = ssl.create_default_context()
                with socket.create_connection((hostname, port)) as sock:
                    with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                        cert = ssock.getpeercert()
                        
                        # Check certificate expiration
                        not_after = cert.get('notAfter')
                        if not_after:
                            expire_date = datetime.strptime(not_after, '%b %d %H:%M:%S %Y %Z')
                            days_until_expire = (expire_date - datetime.now()).days
                            if days_until_expire < 30:
                                self.log_finding("high", "SSL/TLS", 
                                                f"SSL certificate expires soon: {days_until_expire} days",
                                                f"Expiration: {expire_date}", url)
                        
                        # Check certificate subject
                        subject = dict(x[0] for x in cert['subject'])
                        if 'commonName' in subject and subject['commonName'] != hostname:
                            self.log_finding("medium", "SSL/TLS", 
                                            "Certificate common name doesn't match hostname",
                                            f"CN: {subject['commonName']}, Host: {hostname}", url)
                        
                        # Check protocol version
                        protocol = ssock.version()
                        if protocol in ['SSLv2', 'SSLv3', 'TLSv1', 'TLSv1.1']:
                            self.log_finding("high", "SSL/TLS", 
                                            f"Insecure protocol version: {protocol}",
                                            "Consider disabling older protocols", url)
                        
                        # Check cipher
                        cipher = ssock.cipher()
                        if cipher:
                            self.log_finding("info", "SSL/TLS", 
                                            f"Current cipher: {cipher[0]}", 
                                            f"Protocol: {protocol}", url)
                            
            except ssl.SSLCertVerificationError as e:
                self.log_finding("high", "SSL/TLS", 
                                "SSL certificate verification failed", 
                                str(e), url)
            except Exception as e:
                self.log_finding("info", "SSL/TLS", 
                                f"Error during SSL check: {str(e)}", None, url)

    def check_security_headers(self):
        """Check important security headers"""
        print("\n[+] Checking security headers...")
        for url in self.discovered_urls:
            try:
                response = self.session.get(url)
                headers = response.headers
                
                security_headers = {
                    'Strict-Transport-Security': {
                        'required': True,
                        'description': 'Enforces HTTPS connections'
                    },
                    'Content-Security-Policy': {
                        'required': True,
                        'description': 'Prevents XSS attacks'
                    },
                    'X-Content-Type-Options': {
                        'required': True,
                        'description': 'Prevents MIME type sniffing'
                    },
                    'X-Frame-Options': {
                        'required': True,
                        'description': 'Prevents clickjacking'
                    },
                    'X-XSS-Protection': {
                        'required': False,
                        'description': 'Legacy XSS protection'
                    },
                    'Referrer-Policy': {
                        'required': False,
                        'description': 'Controls referrer information'
                    },
                    'Permissions-Policy': {
                        'required': False,
                        'description': 'Controls browser features'
                    }
                }
                
                for header, info in security_headers.items():
                    if header in headers:
                        value = headers[header]
                        self.log_finding("info", "Security Headers", 
                                        f"{header}: {value}", 
                                        info['description'], url)
                    elif info['required']:
                        self.log_finding("medium", "Security Headers", 
                                        f"Missing recommended header: {header}", 
                                        info['description'], url)
                        
            except Exception as e:
                self.log_finding("info", "Security Headers", 
                                f"Error checking headers: {str(e)}", None, url)

    def check_http_methods(self):
        """Check enabled HTTP methods"""
        print("\n[+] Checking HTTP methods...")
        for url in self.discovered_urls:
            try:
                response = self.session.options(url)
                allowed_methods = response.headers.get('allow', '')
                
                if allowed_methods:
                    methods = [m.strip() for m in allowed_methods.split(',')]
                    self.log_finding("info", "HTTP Methods", 
                                    f"Allowed methods: {', '.join(methods)}", None, url)
                    
                    dangerous_methods = ['PUT', 'DELETE', 'TRACE', 'CONNECT']
                    for method in dangerous_methods:
                        if method in methods:
                            self.log_finding("medium", "HTTP Methods", 
                                            f"Potentially dangerous method allowed: {method}", 
                                            "Consider disabling unnecessary methods", url)
                else:
                    # Test common methods directly
                    test_methods = ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS', 'TRACE', 'HEAD']
                    for method in test_methods:
                        try:
                            response = self.session.request(method, url, timeout=5)
                            if response.status_code != 405:  # Method Not Allowed
                                self.log_finding("info", "HTTP Methods", 
                                                f"Method {method} appears to be allowed", 
                                                f"Status code: {response.status_code}", url)
                        except:
                            continue
                            
            except Exception as e:
                self.log_finding("info", "HTTP Methods", 
                                f"Error checking HTTP methods: {str(e)}", None, url)

    def check_cookie_security(self):
        """Check cookie security settings"""
        print("\n[+] Checking cookie security...")
        for url in self.discovered_urls:
            try:
                response = self.session.get(url)
                cookies = response.cookies
                
                if not cookies:
                    self.log_finding("info", "Cookies", "No cookies found", None, url)
                    continue
                    
                for cookie in cookies:
                    cookie_info = {
                        'name': cookie.name,
                        'secure': getattr(cookie, 'secure', False),
                        'httponly': getattr(cookie, 'has_nonstandard_attr', lambda x: False)('httponly'),
                        'samesite': getattr(cookie, 'has_nonstandard_attr', lambda x: None)('samesite'),
                        'domain': getattr(cookie, 'domain', None),
                        'path': getattr(cookie, 'path', None)
                    }
                    
                    issues = []
                    if not cookie_info['secure']:
                        issues.append("Missing Secure flag")
                    if not cookie_info['httponly']:
                        issues.append("Missing HttpOnly flag")
                    if not cookie_info['samesite']:
                        issues.append("Missing SameSite attribute")
                    
                    if issues:
                        self.log_finding("medium", "Cookies", 
                                        f"Cookie security issues: {cookie.name}", 
                                        f"Issues: {', '.join(issues)}", url)
                    else:
                        self.log_finding("info", "Cookies", 
                                        f"Secure cookie: {cookie.name}", 
                                        f"Domain: {cookie_info['domain']}, Path: {cookie_info['path']}", url)
                        
            except Exception as e:
                self.log_finding("info", "Cookies", 
                                f"Error checking cookies: {str(e)}", None, url)

    def check_server_info(self):
        """Check for server information exposure"""
        print("\n[+] Checking for server information exposure...")
        for url in self.discovered_urls:
            try:
                response = self.session.get(url)
                headers = response.headers
                
                # Check for server header
                if 'server' in headers:
                    self.log_finding("medium", "Server Info", 
                                    "Server header exposed", 
                                    f"Server: {headers['server']}", url)
                
                # Check for X-Powered-By header
                if 'x-powered-by' in headers:
                    self.log_finding("medium", "Server Info", 
                                    "X-Powered-By header exposed", 
                                    f"X-Powered-By: {headers['x-powered-by']}", url)
                
                # Check for framework information in HTML
                soup = BeautifulSoup(response.text, 'html.parser')
                meta_generator = soup.find('meta', {'name': 'generator'})
                if meta_generator and meta_generator.get('content'):
                    self.log_finding("info", "Server Info", 
                                    "Generator meta tag exposed", 
                                    f"Generator: {meta_generator['content']}", url)
                
                # Check for common framework patterns
                framework_patterns = {
                    'wordpress': r'wp-content|wp-includes|wordpress',
                    'drupal': r'drupal|sites\/all|sites\/default',
                    'joomla': r'joomla|components\/com_|templates\/',
                    'laravel': r'laravel|csrf-token',
                    'django': r'csrfmiddlewaretoken|django',
                    'rails': r'rails|csrf-param',
                    'asp.net': r'asp.net|__viewstate',
                }
                
                for framework, pattern in framework_patterns.items():
                    if re.search(pattern, response.text, re.IGNORECASE):
                        self.log_finding("info", "Server Info", 
                                        f"Possible {framework} framework detected", 
                                        "Framework detection based on content patterns", url)
                        
            except Exception as e:
                self.log_finding("info", "Server Info", 
                                f"Error checking server info: {str(e)}", None, url)

    def check_clickjacking(self):
        """Check for clickjacking protection"""
        print("\n[+] Checking for clickjacking protection...")
        for url in self.discovered_urls:
            try:
                response = self.session.get(url)
                headers = response.headers
                
                # Check for X-Frame-Options header
                if 'x-frame-options' in headers:
                    xfo = headers['x-frame-options'].lower()
                    if xfo in ['deny', 'sameorigin']:
                        self.log_finding("info", "Clickjacking", 
                                        "Clickjacking protection enabled", 
                                        f"X-Frame-Options: {headers['x-frame-options']}", url)
                    else:
                        self.log_finding("medium", "Clickjacking", 
                                        "X-Frame-Options set to potentially insecure value", 
                                        f"X-Frame-Options: {headers['x-frame-options']}", url)
                else:
                    self.log_finding("medium", "Clickjacking", 
                                    "X-Frame-Options header missing", 
                                    "Clickjacking protection not enabled", url)
                
                # Check for Content-Security-Policy frame-ancestors
                if 'content-security-policy' in headers:
                    csp = headers['content-security-policy'].lower()
                    if 'frame-ancestors' in csp:
                        self.log_finding("info", "Clickjacking", 
                                        "Clickjacking protection via CSP", 
                                        f"CSP: {headers['content-security-policy']}", url)
                        
            except Exception as e:
                self.log_finding("info", "Clickjacking", 
                                f"Error checking clickjacking protection: {str(e)}", None, url)

    def run_all_checks(self):
        """Execute all security checks"""
        print(f"\n{'='*60}")
        print(f"Starting comprehensive security scan for {self.target_url}")
        print(f"Platform: {self.os_platform}")
        print(f"{'='*60}")
        
        # Check Docker availability first
        self.check_docker_availability()
        
        # First crawl URLs
        self.crawl_urls()
        
        # Check for login forms and prompt for credentials
        self.check_login_forms()
        
        # Run web application security checks
        print("\n[+] Running web application security checks...")
        self.check_js_ip_exposure()
        self.check_xss()
        self.check_sql_injection()
        self.check_ssl_tls()
        self.check_security_headers()
        self.check_http_methods()
        self.check_cookie_security()
        self.check_server_info()
        self.check_clickjacking()
        
        # Run Docker security checks (if Docker is available)
        if self.docker_available:
            self.run_docker_security_checks()
        
        print(f"\n{'='*60}")
        print("Security scan completed!")
        print(f"{'='*60}")
        
        return self.findings

    def generate_csv_report(self, findings, filename):
        """Generate CSV report from findings"""
        try:
            with open(filename, 'w', newline='', encoding='utf-8') as csvfile:
                fieldnames = ['Severity', 'Category', 'Message', 'Evidence', 'URL', 'Timestamp']
                writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
                
                writer.writeheader()
                for finding in findings:
                    writer.writerow({
                        'Severity': finding['severity'],
                        'Category': finding['category'],
                        'Message': finding['message'],
                        'Evidence': finding['evidence'] or '',
                        'URL': finding['url'] or '',
                        'Timestamp': finding['timestamp']
                    })
            
            print(f"CSV report generated: {filename}")
            return True
        except Exception as e:
            print(f"Error generating CSV report: {e}")
            return False

    def generate_text_report(self, findings, filename):
        """Generate text report from findings"""
        try:
            with open(filename, 'w', encoding='utf-8') as f:
                f.write(f"Comprehensive Security Scan Report\n")
                f.write(f"==================================\n\n")
                f.write(f"Target: {self.target_url}\n")
                f.write(f"Platform: {self.os_platform}\n")
                f.write(f"Docker Available: {'Yes' if self.docker_available else 'No'}\n")
                f.write(f"Authentication: {'Authenticated' if self.authenticated else 'Not authenticated'}\n")
                f.write(f"Scan Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
                f.write(f"Total URLs Discovered: {len(self.discovered_urls)}\n")
                f.write(f"Total Findings: {len(findings)}\n\n")
                
                # Group by severity
                severity_order = ['high', 'medium', 'low', 'info']
                findings_by_severity = {sev: [] for sev in severity_order}
                
                for finding in findings:
                    findings_by_severity[finding['severity']].append(finding)
                
                for severity in severity_order:
                    sev_findings = findings_by_severity[severity]
                    if not sev_findings:
                        continue
                    
                    f.write(f"\n{severity.upper()} SEVERITY FINDINGS ({len(sev_findings)}):\n")
                    f.write('-' * 80 + '\n')
                    
                    for i, finding in enumerate(sev_findings, 1):
                        f.write(f"\n{i}. {finding['category']}\n")
                        f.write(f"   Message: {finding['message']}\n")
                        if finding['evidence']:
                            f.write(f"   Evidence: {finding['evidence']}\n")
                        f.write(f"   URL: {finding['url']}\n")
                        f.write(f"   Timestamp: {finding['timestamp']}\n")
                
                # Summary
                f.write(f"\n\nSUMMARY:\n")
                f.write('-' * 80 + '\n')
                f.write(f"High: {len(findings_by_severity['high'])}\n")
                f.write(f"Medium: {len(findings_by_severity['medium'])}\n")
                f.write(f"Low: {len(findings_by_severity['low'])}\n")
                f.write(f"Info: {len(findings_by_severity['info'])}\n")
                f.write(f"Total: {len(findings)}\n")
            
            print(f"Text report generated: {filename}")
            return True
        except Exception as e:
            print(f"Error generating text report: {e}")
            return False
        
from config import URLS

def main():
    for target_url in URLS:
        """Main function"""
        print("Comprehensive Security Scanner with Docker Benchmarking")
        print("======================================================")
        
        # Get target URL from user
        # target_url = input("Enter the target URL (e.g., https://localhost:8000): ").strip()
        if not target_url:
            print("Error: Target URL is required")
            sys.exit(1)
        
        # Validate URL format
        if not target_url.startswith(('http://', 'https://')):
            target_url = 'https://' + target_url
        
        try:
            parsed_url = urlparse(target_url)
            if not parsed_url.netloc:
                print("Error: Invalid URL format")
                sys.exit(1)
        except:
            print("Error: Invalid URL format")
            sys.exit(1)
        
        # Create scanner instance
        scanner = ComprehensiveSecurityScanner(target_url)
        
        # Run all checks
        findings = scanner.run_all_checks()
        
        # Generate reports
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        csv_filename = f"security_scan_{timestamp}.csv"
        txt_filename = f"security_scan_{timestamp}.txt"
        
        csv_success = scanner.generate_csv_report(findings, csv_filename)
        txt_success = scanner.generate_text_report(findings, txt_filename)
        
        print(f"\nScan completed. Reports saved as:")
        if csv_success:
            print(f" - {csv_filename}")
        if txt_success:
            print(f" - {txt_filename}")

if __name__ == "__main__":
    main()