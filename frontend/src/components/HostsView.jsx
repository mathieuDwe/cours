import React from 'react';
import { Server, Radio, Wifi, Globe, Monitor, Smartphone, Cpu } from 'lucide-react';

const hosts = [
  { ip: '192.168.1.1', hostname: 'router.home', mac: 'A0:F1:C2:34:56:78', os: 'Linux', ports: [22, 80, 443] },
  { ip: '192.168.1.50', hostname: 'workstation', mac: 'B8:CA:3A:98:76:54', os: 'Windows 10', ports: [22, 80, 445, 3389] },
  { ip: '192.168.1.100', hostname: 'pi-server', mac: 'C0:25:06:F8:E2:D0', os: 'Raspbian', ports: [22, 80, 3306] },
  { ip: '192.168.1.200', hostname: 'smart-tv', mac: 'D8:0D:17:11:22:33', os: 'Tizen', ports: [80, 443] },
];

const osColors = {
  'Linux': { bg: '#e8f5e9', text: '#1b5e20', dot: '#28a745' },
  'Windows 10': { bg: '#e3f2fd', text: '#0d47a1', dot: '#2196F3' },
  'Windows 11': { bg: '#e3f2fd', text: '#0d47a1', dot: '#2196F3' },
  'Raspbian': { bg: '#fce4ec', text: '#880e4f', dot: '#e91e63' },
  'Tizen': { bg: '#fff3e0', text: '#e65100', dot: '#ff9800' },
};

const portService = (port) => {
  const services = {
    22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS', 80: 'HTTP',
    110: 'POP3', 143: 'IMAP', 443: 'HTTPS', 445: 'SMB', 3306: 'MySQL',
    3389: 'RDP', 5432: 'PostgreSQL', 27017: 'MongoDB', 8080: 'HTTP-Proxy',
    8443: 'HTTPS-Alt',
  };
  return services[port] || 'Service';
};

export default function HostsView() {
  return (
    <div className="space-y-6 animate-fadeInUp">
      <div>
        <h1 className="text-2xl font-bold text-white mb-1">Hôtes découverts</h1>
        <p className="text-sm text-white/60">{hosts.length} hôte(s) sur le réseau</p>
      </div>

      <div className="grid gap-4 sm:grid-cols-2">
        {hosts.map((host) => {
          const osStyle = osColors[host.os] || { bg: '#f8f9fa', text: '#666', dot: '#6c757d' };
          return (
            <div key={host.ip} className="bg-white rounded-xl shadow-sm overflow-hidden border border-[#e9ecef] card-hover">
              {/* Header with IP & status */}
              <div className="flex items-center justify-between p-5 border-b border-[#e9ecef]">
                <div className="flex items-center gap-3">
                  <div className="w-10 h-10 rounded-xl bg-gradient-to-br from-[#667eea] to-[#764ba2] flex items-center justify-center">
                    <Server className="h-5 w-5 text-white" />
                  </div>
                  <div>
                    <h3 className="text-base font-bold text-[#1e3c72]">{host.hostname}</h3>
                    <p className="text-xs font-mono text-[#667eea] font-semibold">{host.ip}</p>
                  </div>
                </div>
                <span className="status-dot up" title="En ligne" />
              </div>

              <div className="p-5 space-y-4">
                {/* MAC & OS */}
                <div className="grid grid-cols-2 gap-3">
                  <div className="rounded-lg bg-[#f8f9fa] border border-[#e9ecef] p-3">
                    <span className="text-[10px] font-bold text-[#666] uppercase tracking-wider flex items-center gap-1.5">
                      <Radio className="h-3 w-3" /> MAC
                    </span>
                    <p className="text-xs font-mono text-[#333] font-semibold mt-1 break-all">{host.mac}</p>
                  </div>
                  <div className="rounded-lg p-3 border" style={{ background: osStyle.bg, borderColor: osStyle.dot + '40' }}>
                    <span className="text-[10px] font-bold uppercase tracking-wider flex items-center gap-1.5" style={{ color: osStyle.text }}>
                      <Cpu className="h-3 w-3" /> OS
                    </span>
                    <p className="text-xs font-bold mt-1 flex items-center gap-1.5" style={{ color: osStyle.text }}>
                      <span className="w-1.5 h-1.5 rounded-full" style={{ background: osStyle.dot }} />
                      {host.os}
                    </p>
                  </div>
                </div>

                {/* Ports */}
                <div>
                  <span className="text-[10px] font-bold text-[#666] uppercase tracking-wider flex items-center gap-1.5 mb-2">
                    <Globe className="h-3 w-3" /> Ports ouverts ({host.ports.length})
                  </span>
                  <div className="flex flex-wrap gap-1.5">
                    {host.ports.map((port) => (
                      <span key={port} className="inline-flex items-center gap-1 text-[10px] font-mono font-bold bg-[#d4edda] border border-[#c3e6cb] text-[#155724] px-2 py-1 rounded-lg">
                        <span className="w-1 h-1 rounded-full bg-[#28a745]" />
                        {port}/{portService(port)}
                      </span>
                    ))}
                  </div>
                </div>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
