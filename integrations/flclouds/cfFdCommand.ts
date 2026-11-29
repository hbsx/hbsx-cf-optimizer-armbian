import { BlockList, isIP } from 'node:net';
import { RescueProblem } from './cfDnsRescue.js';

const blocked = new BlockList();
for (const cidr of ['0.0.0.0/8','10.0.0.0/8','100.64.0.0/10','127.0.0.0/8',
    '169.254.0.0/16','172.16.0.0/12','192.0.0.0/24','192.0.2.0/24','192.88.99.0/24',
    '192.168.0.0/16','198.18.0.0/15','198.51.100.0/24','203.0.113.0/24','224.0.0.0/4','240.0.0.0/4']) {
    const [address, prefix] = cidr.split('/'); blocked.addSubnet(address, Number(prefix), 'ipv4');
}

export function customFdAddress(value: string): string {
    if (isIP(value) !== 4 || blocked.check(value, 'ipv4')) {
        throw new RescueProblem('FD 自定义地址须为公网 IPv4，不接受内网、保留地址或域名。');
    }
    return value;
}

// Bare commands select the measured winner; an explicit address authorizes only
// this one DNS change. It never enlarges a scanner/cache/rescue allowlist.
export function parseFdCommand(command: string, env: NodeJS.ProcessEnv = process.env): { port: 443 | 8443; ip?: string } | null {
    const match = command.match(/^\/fd(443|8443|tj|nj)(?:\s+([^\s]+))?$/);
    if (!match) return null;
    const slot = match[1] === 'nj' || match[1] === '8443' ? 8443 : 443;
    const port = fdCheckPort(env[`CF_PROXY_RESCUE_${slot}_PORT`] || slot);
    if (!match[2]) return { port: slot };
    const parts = match[2].split(':');
    if (parts.length > 2 || parts.length === 2 && parts[1] !== String(port)) {
        throw new RescueProblem(`IP 后的端口必须与该域名当前配置 ${port} 一致。`);
    }
    return { port: slot, ip: customFdAddress(parts[0]) };
}

export function fdCheckPort(value: string | number): number {
    if (!/^[1-9][0-9]{0,4}$/.test(String(value)) || Number(value)>65535
        || [80,8080,8880,2052,2082,2086,2095].includes(Number(value))) {
        throw new RescueProblem('请输入合法的 TLS 端口；已禁用 80、8080 等明文端口。');
    }
    return Number(value);
}

export function parseFdCheck(command: string): { ip?: string; ports: number[] } | null {
    if (command === '/fdcheck') return { ports: [] };
    const match = command.match(/^\/fdcheck ([^\s]+)$/);
    if (!match) return null;
    const parts = match[1].split(':');
    if (parts.length > 2) {
        throw new RescueProblem('用法：/fdcheck 检测当前 FD，或 /fdcheck IPv4:TLS端口。');
    }
    return { ip: customFdAddress(parts[0]), ports: parts.length === 2 ? [fdCheckPort(parts[1])] : [443,8443] };
}
