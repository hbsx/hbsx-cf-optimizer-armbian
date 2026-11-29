#!/usr/bin/env python3
"""Owner-only reverse-proxy DNS commands; snapshots and probes remain in RAM."""
import copy
import contextlib
import datetime as dt
import ipaddress
import json
import math
import os
import re
import stat
import time

import dns_update
import proxy_scan
import telegram_control as control

USAGE = '/fd443 [IPv4或IPv4:443] 更新 tj\n/fd8443 [IPv4或IPv4:443] 更新 nj（NRT，实际端口 443）\n/fdcheck 检测当前 tj/nj；/fdcheck IPv4:TLS端口 检测指定地址，均不改 DNS\n不带 IP 使用同端口优选第一名；自定义 IP 仅做公开 TLS 检查。\n/tj 查询；/usetj [地区] [名次]；/settj IPv4 使用已授权地址'


class CheckLimited(control.Problem):
    pass


class CandidateFailed(control.Problem):
    """Only a failed endpoint probe permits trying the next candidate."""


# Process memory only. A fresh scan or a worker restart clears these exclusions.
FAILED_CANDIDATES = {}
FAILURE_TTL = 15 * 60
MAX_SWITCH_CANDIDATES = 8
READONLY_RUNTIME = control.Path('/run/cf-optimizer-bridge')
FD_SLOTS = {'/fd443': 443, '/fdtj': 443, '/fd8443': 8443, '/fdnj': 8443}


def fd_slot(text):
    words = text.strip().split()
    return FD_SLOTS.get(words[0]) if words else None


def prune_failures(stamp):
    now = time.monotonic()
    for item, expires in list(FAILED_CANDIDATES.items()):
        if item[0] != stamp or expires <= now:
            del FAILED_CANDIDATES[item]


def remember_failure(stamp, row):
    prune_failures(stamp)
    if len(FAILED_CANDIDATES) >= 256:
        del FAILED_CANDIDATES[min(FAILED_CANDIDATES, key=FAILED_CANDIDATES.get)]
    FAILED_CANDIDATES[(stamp, row['ip'], row['port'])] = time.monotonic() + FAILURE_TTL


def custom_address(value):
    try:
        address = ipaddress.IPv4Address(value)
        blocked = ('192.0.0.0/24', '192.88.99.0/24')
        if (not address.is_global or address.is_multicast
                or any(address in ipaddress.ip_network(net) for net in blocked)):
            raise ValueError()
        return address
    except ValueError:
        raise control.Problem('FD 自定义地址须为公网 IPv4，不接受内网、保留地址或域名。') from None


def parse_fd(text, expected_port=None):
    words = text.strip().split()
    slot = fd_slot(text)
    if slot is None:
        return None
    if len(words) > 2:
        raise control.Problem(USAGE)
    port = expected_port if expected_port is not None else slot
    if len(words) == 1:
        return slot, None
    parts = words[1].split(':')
    if len(parts) > 2 or len(parts) == 2 and parts[1] != str(port):
        raise control.Problem('IP 后的端口必须与该域名当前配置 {} 一致。'.format(port))
    return slot, str(custom_address(parts[0]))


def parse_fdcheck(text):
    words = text.strip().split()
    if not words or words[0] != '/fdcheck':
        return None
    if len(words) == 1:
        return None, ()
    if len(words) != 2:
        raise control.Problem(USAGE)
    parts = words[1].split(':')
    if len(parts) > 2:
        raise control.Problem(USAGE)
    return str(custom_address(parts[0])), (check_port(parts[1]),) if len(parts) == 2 else (443, 8443)


def check_port(value):
    if (not re.fullmatch(r'[1-9][0-9]{0,4}', str(value)) or int(value)>65535
            or int(value) in proxy_scan.PLAINTEXT_PORTS):
        raise control.Problem('请输入合法的 TLS 端口；已禁用 80、8080 等明文端口。')
    return int(value)


def parse(text):
    words = text.strip().split()
    if not words or words[0] not in ('/tj', '/usetj', '/settj'):
        return None
    command, args = words[0], words[1:]
    if command == '/tj' and not args:
        return command, '', 1
    if command == '/usetj' and len(args) <= 2:
        region, rank = '', 1
        if args and args[0] in proxy_scan.COLOS:
            region, args = args[0], args[1:]
        if args:
            if len(args) != 1 or not re.fullmatch(r'[1-9]|10', args[0]):
                raise control.Problem(USAGE)
            rank = int(args[0])
        return command, region, rank
    if command == '/settj' and len(args) == 1:
        try:
            address = ipaddress.IPv4Address(args[0])
            if not address.is_global or address.is_multicast:
                raise ValueError()
            return command, str(address), 1
        except ValueError:
            pass
    raise control.Problem(USAGE)


def configuration(settings, requested_port=None):
    env = settings.proxy_control_env
    legacy_port = env.get('CF_PROXY_DNS_PORT', '443')
    if requested_port is not None and requested_port not in (443, 8443):
        raise control.Problem('FD 更新仅支持 443 或 8443。')
    slot_text = str(requested_port) if requested_port is not None else legacy_port
    port_text = env.get('CF_PROXY_DNS_{}_PORT'.format(slot_text), '') or slot_text
    name = env.get('CF_PROXY_DNS_{}_NAME'.format(slot_text), '')
    if not name and slot_text == legacy_port:
        name = env.get('CF_PROXY_DNS_NAME', '')
    name = name.lower().rstrip('.')
    if not name or name == settings.dns[2]:
        raise control.Problem('请配置独立的 CF_PROXY_DNS_NAME；原优选域名不会被修改。')
    other = env.get('CF_PROXY_DNS_{}_NAME'.format('8443' if slot_text == '443' else '443'), '')
    if not other and slot_text == '8443' and legacy_port == '443':
        other = env.get('CF_PROXY_DNS_NAME', '')
    if other and name == other.lower().rstrip('.'):
        raise control.Problem('两个 FD 目标必须使用不同的域名。')
    values = dict(env, CF_DNS_ENABLED='1', CF_DNS_NAME=name)
    dns = dns_update.configuration(values)
    if (not re.fullmatch(r'[1-9][0-9]{0,4}', port_text) or not 1 <= int(port_text) <= 65535
            or int(port_text) in proxy_scan.PLAINTEXT_PORTS):
        raise control.Problem('反代 DNS 端口配置不合法。')
    config = proxy_scan.Settings(dict(env, CF_PROXY_VERIFY_NODE='1'), base=control.BASE)
    config.preferred_colo = env.get('CF_PROXY_DNS_{}_COLO'.format(slot_text), '') or preferred_colo(int(port_text))
    if config.preferred_colo not in proxy_scan.COLOS:
        raise control.Problem('FD 优先机房必须属于亚太机房列表。')
    config.custom_target_ports = any(env.get('CF_PROXY_DNS_{}_PORT'.format(n)) for n in (443,8443))
    return dns, int(port_text), config


def preferred_colo(port):
    return 'HKG' if port == 8443 else 'NRT'


def snapshot(config, port, now=None):
    path = config.output / 'best-proxy-ips.json'
    try:
        with path.open('r', encoding='utf-8') as f:
            text = f.read(65537)
        if len(text) > 65536:
            raise ValueError()
        data = json.loads(text)
        generated = dt.datetime.fromisoformat(data['generated_at'])
        if generated.tzinfo is None:
            raise ValueError()
        age = (now or dt.datetime.now(dt.timezone.utc)) - generated
        if not -300 <= age.total_seconds() <= 96 * 3600 or data.get('node_verified') is not True:
            raise ValueError()
        prune_failures(data['generated_at'])
        rows, seen = [], set()
        for region in proxy_scan.COLOS:
            for row in data['regions'].get(region, []):
                if (row.get('node_verified') is not True or row.get('port') != port
                        or row.get('port') in proxy_scan.PLAINTEXT_PORTS
                        or row.get('colo') != region or proxy_scan.key(row) not in config.allowed_nodes):
                    continue
                address = ipaddress.IPv4Address(row['ip'])
                if not address.is_global or address.is_multicast:
                    continue
                if any(isinstance(row[k], bool) or not math.isfinite(row[k]) or row[k] <= 0
                       for k in ('mbps', 'tcp_ms')):
                    continue
                if proxy_scan.key(row) not in seen:
                    if (data['generated_at'], row['ip'], port) in FAILED_CANDIDATES:
                        continue
                    rows.append(dict(row))
                    seen.add(proxy_scan.key(row))
        preferred = getattr(config, 'preferred_colo', preferred_colo(port))
        return sorted(rows, key=lambda r: (r['colo'] != preferred, -r['mbps'], r['tcp_ms'], r['ip'])), data['generated_at']
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        raise control.Problem('RAM 中没有有效的近期反代优选结果；请先运行反代优选。') from None


def verify(row, config):
    config.check_runtime()
    # Prober checks the exact local IP:port allowlist again before private WS data.
    prober = proxy_scan.Prober(config)
    try:
        public = prober.probe(row)
        if not public.get('ok') or public.get('colo') != row['colo']:
            raise CandidateFailed('反代公开 CF 检查未通过，未提交 DNS 更新。')
        node = prober.probe(row, node=True)
        if not node.get('ok') or node.get('colo') != row['colo']:
            raise CandidateFailed('反代实际节点握手未通过，未提交 DNS 更新。')
        return node['tcp_ms']
    except proxy_scan.RateLimited:
        raise CheckLimited('反代检测返回限流，已停止检查，保留原记录。') from None
    except proxy_scan.Problem:
        raise control.Problem('反代验证失败或接口限流，保留原记录。') from None


def verify_custom(row, config):
    """A custom command never discloses a private Host/path to a new endpoint."""
    try:
        config.check_runtime()
        result = proxy_scan.Prober(config).probe(row)
        if (not result.get('ok') or result.get('colo') not in proxy_scan.COLOS
                or row['colo'] and result['colo'] != row['colo']):
            raise control.Problem('自定义 FD 未通过亚太 CF / TLS 检查，保留原记录。')
        return result
    except proxy_scan.RateLimited:
        raise CheckLimited('公开检测返回限流，已停止请求，保留原记录。') from None
    except proxy_scan.Problem:
        raise control.Problem('自定义 FD 公开验证失败或接口限流，保留原记录。') from None


def check_public(row, config, public_probe=None):
    measured = (public_probe or verify_custom)(row, config)
    delay = measured['tcp_ms']
    if (measured.get('colo') not in proxy_scan.COLOS or isinstance(delay, bool)
            or not math.isfinite(delay) or delay <= 0
            or row['colo'] and measured['colo'] != row['colo']):
        raise control.Problem('FD 公开检查结果无效或机房变化，保留原记录。')
    return measured


def check_fd(text, settings, public_probe=None, lock=None, sleep=None, client_factory=None, deadline=None):
    parsed = parse_fdcheck(text)
    if parsed is None:
        raise control.Problem(USAGE)
    ip, ports = parsed
    lines = ['FD 端口检测：' + ip if ip else '当前 FD IP:端口检测（读取 DNS 当前记录）']
    targets = []
    deadline = min(deadline, time.monotonic()+85) if deadline is not None else time.monotonic()+85
    def readonly_config(config):
        if not config.output.is_dir() and READONLY_RUNTIME.is_dir() and not READONLY_RUNTIME.is_symlink():
            # A reboot can remove the scan directory. Read-only probes write no
            # scan files and can validate the bot's existing tmpfs directory.
            config = copy.copy(config)
            config.output = READONLY_RUNTIME
        return config
    with (lock or control.update_lock)():
        if ip:
            _, _, config = configuration(settings)
            config = readonly_config(config)
            targets = [(ip, port, '', config) for port in ports]
        else:
            for slot in (443,8443):
                dns, port, config = configuration(settings, slot)
                config = readonly_config(config)
                client = (client_factory or control.ControlDNS)(*dns)
                records = client.records()
                label = 'FD {} · {}'.format(port, client.name)
                ips = list(dict.fromkeys(r['content'] for r in records if r['type']=='A'))
                targets.extend((value, port, label, config) for value in ips[:4])
                if not ips:lines.append(label+'：暂无 IPv4 A 记录，未检测。')
                if len(ips)>4:lines.append(label+'：本次检测前 4 个 IPv4，其余未检测。')
                if any(r['type']=='AAAA' for r in records):lines.append(label+'：IPv6 FD 检测暂不支持。')
        for address,port,label,config in targets:
            if time.monotonic()>=deadline:
                lines.append('检测时间已用尽，其余地址未检测。');break
            if label:lines.append(label)
            try:
                row = dict(ip=str(custom_address(address)), port=check_port(port), colo='', brand='Manual')
                first = check_public(row, config, public_probe)
                row['colo'] = first['colo']
                (sleep or time.sleep)(1)
                if time.monotonic()>=deadline:
                    lines.append('{}:{}：未完成两轮检查，检测时间已用尽。'.format(address,port));break
                check_public(row, config, public_probe)
                lines.append('{}：两轮公开 CF/TLS 检查通过（{}）；{}:{} 可连通。'.format(
                    port, row['colo'], address, port))
            except CheckLimited:
                raise
            except control.Problem:
                lines.append('{}：未通过两轮公开 CF/TLS 检查，不能确认 {}:{} 可用。'.format(port,address,port))
    if not targets:lines.append('没有可检测的当前 FD IPv4 记录。')
    return '\n'.join(lines + ['本次仅检测，未修改 DNS；未验证实际节点或下载速度。'])


def other_port_hint(ip, failed_port, config, public_probe=None):
    other = 8443 if failed_port == 443 else 443
    try:
        row = dict(ip=ip, port=other, colo='', brand='Manual')
        check_public(row, config, public_probe)
        if getattr(config, 'custom_target_ports', False):
            return '{} 未通过检查，{} 公开检查通过；后者不匹配此域名配置，未自动改端口或域名。'.format(failed_port, other)
        target = 'nj' if other == 8443 else 'tj'
        return ('{} 未通过检查，但 {} 公开检查通过。若客户端使用 {}，可发送 /fd{} {}:{} 更新 {}；'
                '不会自动换端口或域名。').format(failed_port, other, other, other, ip, other, target)
    except CheckLimited:
        raise
    except control.Problem:
        return '{} 未通过检查，{} 也未检测通过；请核对 IP 和端口。'.format(failed_port, other)


def handle(text, settings, client=None, probe=None, sleep=None, lock=None, public_probe=None,
           deadline=None, _selected=None, _config=None, _baseline=None):
    automatic = text.strip() in tuple(FD_SLOTS) + ('/usetj',)
    target_port = fd_slot(text)
    custom_ip = None
    dns, port, config = (_config if _config is not None else
                         configuration(settings, target_port) if target_port else configuration(settings))
    fd = parse_fd(text, port)
    if fd is not None:
        target_port, custom_ip = fd
        text = '/settj ' + custom_ip if custom_ip else '/usetj'
    parsed = parse(text)
    if parsed is None:
        raise control.Problem(USAGE)
    command, arg, rank = parsed
    preferred = getattr(config, 'preferred_colo', preferred_colo(port))
    client = client or control.ControlDNS(*dns)
    if command == '/tj':
        records = client.records()
        lines = [client.name + '（反代端口 {}）'.format(port)]
        lines += [r['type'] + ' ' + r['content'] for r in records] or ['暂无地址记录。']
        try:
            rows, timestamp = snapshot(config, port)
            lines.append('最近优选：' + timestamp + '；同端口 {} 优先，同组按下载速度排序'.format(preferred))
            for region in proxy_scan.COLOS:
                for index, row in enumerate((r for r in rows if r['colo'] == region), 1):
                    lines.append('{} {}. {}:{} | {:.1f} Mbps | {:.0f} ms'.format(
                        region, index, row['ip'], port, row['mbps'], row['tcp_ms']))
            if not rows:
                lines.append('暂无同端口且通过节点验证的候选。')
        except control.Problem as e:
            lines.append(str(e))
        lines.append(USAGE)
        return '\n'.join(lines)
    if automatic and _selected is None:
        rows, stamp = snapshot(config, port)
        if not rows:
            raise control.Problem('没有可检查的同端口候选；请 /fdscan 重新优选，DNS 未修改。')
        limit = min(deadline, time.monotonic() + 75) if deadline is not None else time.monotonic() + 75
        failures, baseline = [], []
        with (lock or control.update_lock)():
            for index, candidate in enumerate(rows[:MAX_SWITCH_CANDIDATES], 1):
                if time.monotonic() >= limit:
                    raise control.Problem('\n'.join(failures + ['本次候选检查时间已用尽，DNS 未修改；请 /fdscan 刷新后再试。']))
                try:
                    result = handle(text, settings, client=client, probe=probe, sleep=sleep,
                                    lock=contextlib.nullcontext, public_probe=public_probe,
                                    deadline=limit, _selected=candidate, _config=(dns, port, config),
                                    _baseline=baseline)
                    return '\n'.join(failures + [result])
                except CandidateFailed as error:
                    remember_failure(stamp, candidate)
                    failures.append('跳过候选 {}：{}:{}；{}'.format(
                        index, candidate['ip'], port, str(error).splitlines()[-1]))
        raise control.Problem('\n'.join(failures + [
            '已检查 {} 个同端口候选，均未通过两轮验证，DNS 未修改；请 /fdscan 重新优选。'.format(min(len(rows), MAX_SWITCH_CANDIDATES))]))
    if custom_ip:
        row = dict(ip=custom_ip, port=port, colo='', brand='Manual')
    elif _selected is not None:
        row = _selected
    elif command == '/usetj':
        rows, _ = snapshot(config, port)
        rows = [r for r in rows if not arg or r['colo'] == arg]
        if rank > len(rows):
            raise control.Problem('该地区/名次没有同端口的有效候选；请 /tj 查询。')
        row = rows[rank - 1]
    else:
        rows = [r for r in config.seeds if r['ip'] == arg and r['port'] == port]
        if not rows:
            raise control.Problem('该 IP:端口不在本机节点验证允许列表内，未修改；请 /tj 查询候选。')
        row = rows[0]
    chosen = copy.copy(settings)
    chosen.colo = row['colo']
    def validator(value):
        if custom_ip and value == custom_ip:
            return custom_address(value)
        if value != row['ip'] or (value, port) not in config.allowed_nodes:
            raise control.Problem('反代候选不在允许列表内，未修改。')
        return ipaddress.IPv4Address(value)
    old_records, rounds = [], []
    def observe_before(records):
        if _baseline is not None:
            fingerprint = dns_update.fingerprint(records)
            if _baseline and _baseline[0] != fingerprint:
                raise control.Problem('检查候选期间 DNS 已变化，本次未覆盖；请 /dns 查询后重发。')
            if not _baseline:
                _baseline.append(fingerprint)
        old_records[:] = records
    def probe_round(*_):
        index = len(rounds) + 1
        old_samples = []
        try:
            if deadline is not None and time.monotonic() >= deadline:
                raise control.Problem('本次候选检查时间已用尽，未提交 DNS 更新。')
            if custom_ip:
                measured = check_public(row, config, public_probe)
                delay = measured['tcp_ms']
                row['colo'] = chosen.colo = measured['colo']
            else:
                delay = (probe or verify)(row, config)
            if deadline is not None and time.monotonic() >= deadline:
                raise control.Problem('本次候选检查时间已用尽，未提交 DNS 更新。')
        except control.Problem as error:
            rounds.append('第 {} 轮：新 {}:{} {}检查失败。'.format(index, row['ip'], port, '公开 TLS ' if custom_ip else '节点'))
            if custom_ip and index == 1 and not isinstance(error, CheckLimited):
                raise control.Problem(str(error) + '\n' + other_port_hint(custom_ip, port, config, public_probe)) from None
            raise
        for record in old_records:
            if record['type'] != 'A':
                continue
            ip = record['content']
            if ip == row['ip']:
                old_samples.append((delay, ip))
            elif (ip, port) in config.allowed_nodes:
                measured = proxy_scan.Prober(config).tcp(dict(ip=ip, port=port))
                if measured:
                    old_samples.append((measured['tcp_ms'], ip))
        if old_samples:
            old_delay, old_ip = min(old_samples)
            old = '旧最快 {} {:.2f} ms'.format(old_ip, old_delay)
        else:
            addresses = [r['content'] for r in old_records if r['type'] == 'A']
            if addresses and all((ip, port) not in config.allowed_nodes for ip in addresses):
                old = '旧 IP 未在节点验证名单，未测延迟（不代表不通）'
            else:
                old = '旧 IP 未取得有效 TCP 延迟（未确认故障）'
        rounds.append('第 {} 轮：{}；新 {} {:.2f} ms；{}检查通过。'.format(
            index, old, row['ip'], delay, '公开 TLS ' if custom_ip else '节点'))
        return delay
    header = ['DNS 比较：{}（端口 {}）'.format(client.name, port),
              '规则：手动指定 FD IP，两轮公开 TLS 检查通过后更新；不验证实际节点。' if custom_ip else
              '规则：指定反代 IP，两轮节点检查通过后更新。' if command == '/settj'
              else '规则：同端口 {0} 优先，同组按下载排名；{0} 无合格候选再选其他亚太机房，两轮节点验证通过才更新。'.format(preferred)]
    try:
        result = control.switch(row['ip'], chosen, client, validator=validator, probe=probe_round,
                                sleep=sleep, lock=lock, observe_before=observe_before)
    except control.Problem as error:
        kind = (CheckLimited if isinstance(error, CheckLimited) else
                CandidateFailed if isinstance(error, CandidateFailed) else control.Problem)
        raise kind('\n'.join(header + rounds + [str(error)])) from None
    if custom_ip:
        result = result.replace('节点检查', '公开 TLS 检查')
    return '\n'.join(header + rounds + [result.replace('/dns', '/tj'),
                '客户端端口保持 {} 不变。'.format(port)])


@contextlib.contextmanager
def scan_update_lock():
    # The root launcher holds fd 9 across the entire scan and TG notification.
    # flock on that inherited open-file description must never be unlocked here.
    try:
        inherited = os.fstat(9)
    except OSError:
        inherited = None
    actual = os.stat('/run/lock/cf-optimizer.lock')
    if (inherited is not None and stat.S_ISREG(inherited.st_mode)
            and (inherited.st_dev, inherited.st_ino) == (actual.st_dev, actual.st_ino)):
        try:
            control.fcntl.flock(9, control.fcntl.LOCK_EX | control.fcntl.LOCK_NB)
        except (OSError, AttributeError):
            raise control.Problem('自动更新无法确认优选运行锁，未提交 DNS 更新。') from None
        yield
    else:
        with control.update_lock():
            yield


def auto_after_scan(scan_settings, payload, client=None, probe=None, sleep=None, lock=None,
                    client_factory=None):
    """Only called after this scan successfully replaces its RAM snapshot."""
    env = scan_settings.control_env
    if env.get('CF_PROXY_DNS_AUTO_ENABLED', '0') == '0':
        return '反代 DNS：自动更新未启用。'
    if env.get('CF_PROXY_DNS_AUTO_ENABLED') != '1':
        return '反代 DNS：CF_PROXY_DNS_AUTO_ENABLED 必须为 0 或 1，未修改。'
    try:
        settings = control.Settings(dict(env, CF_TG_CONTROL_ENABLED='1'))
        targets = []
        legacy = env.get('CF_PROXY_DNS_PORT', '443')
        for port in (443, 8443):
            name = env.get('CF_PROXY_DNS_{}_NAME'.format(port), '')
            if not name and str(port) == legacy:
                name = env.get('CF_PROXY_DNS_NAME', '')
            if name:
                targets.append(('/fd{}'.format(port), port))
        # Keep legacy single-domain installations, including other TLS ports.
        if not targets:
            targets = [('/usetj', None)]
        results = []
        with (lock or scan_update_lock)():
            # A previous or concurrently replaced snapshot is never this run's result.
            path = settings.runtime / 'best-proxy-ips.json'
            stopped = None
            for command, port in targets:
                label = 'FD {}'.format(port) if port is not None else 'FD'
                try:
                    dns, actual_port, config = configuration(settings, port)
                    label = 'FD {} · {}'.format(actual_port, dns[2])
                    if stopped:
                        result = stopped
                    elif path.stat().st_size > 65536 or json.loads(path.read_text(encoding='utf-8')) != payload:
                        stopped = result = '本轮优选快照已变化，停止其余更新；已完成的结果见各域名。'
                    else:
                        target_client = client_factory(*dns) if client_factory else client
                        if target_client is not None and target_client.name != dns[2]:
                            raise control.Problem('DNS 客户端域名不匹配，未修改。')
                        result = handle(command, settings, client=target_client, probe=probe,
                                        sleep=sleep, lock=contextlib.nullcontext,
                                        _config=(dns, actual_port, config))
                        if '⚠' in result:
                            stopped = '前一域名更新结果未确认，停止其余更新；请 /dns 查询。'
                except CheckLimited as error:
                    stopped = result = str(error)
                except (control.Problem, dns_update.DNSProblem) as error:
                    result = str(error)
                except Exception:
                    stopped = result = '自动更新结果未确认，停止其余更新；请 /dns 查询，不会自动重试。'
                # Keep both domain summaries ahead of rankings in the 3900-char TG report.
                # Long failed-candidate detail is omitted before the final rounds/outcome.
                if len(result) > 1000:
                    result = '（前部候选检查详情已省略）\n' + result[-970:]
                results.append(label + '\n' + result)
        return 'FD DNS 自动更新：\n' + '\n\n'.join(results)
    except (control.Problem, dns_update.DNSProblem) as e:
        return '反代 DNS 自动更新：' + str(e)
    except Exception:
        return '反代 DNS 自动更新结果未确认；不会自动重试，请 /tj 查询。'
