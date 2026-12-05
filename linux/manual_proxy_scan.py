"""Submit fixed RAM-only requests to the root-owned scan dispatchers."""
import os
from pathlib import Path
import subprocess
import time

import telegram_control as control

REQUEST = Path('/run/cf-optimizer-bridge/fdscan.request')
CF_REQUEST = Path('/run/cf-optimizer-bridge/cfscan.request')


def request_scan(expires_at, request=None, runner=subprocess.run, now=time.time, kind='fd'):
    if kind not in ('cf', 'fd'):
        raise control.Problem('不支持的优选类型，未启动扫描。')
    label = 'CF 官方' if kind == 'cf' else 'FD'
    request = request if request is not None else (CF_REQUEST if kind == 'cf' else REQUEST)
    if now() >= expires_at:
        raise control.Problem('指令已过期，未启动优选。')
    for unit in ('cf-optimizer.service', 'cf-optimizer-proxy.service', 'cf-optimizer-official.service'):
        result = runner(['/usr/bin/systemctl', 'is-active', unit], capture_output=True, text=True, timeout=4)
        if result.stdout.strip() in ('active', 'activating', 'reloading'):
            return 'N1 已有优选任务在运行，请等待本轮结果；未重复启动。'
    path_unit = 'cf-optimizer-cf-request.path' if kind == 'cf' else 'cf-optimizer-fd-request.path'
    dispatcher = runner(['/usr/bin/systemctl', 'is-active', path_unit],
                        capture_output=True, text=True, timeout=4)
    if dispatcher.returncode or dispatcher.stdout.strip() != 'active':
        raise control.Problem('N1 手动优选入口尚未启用，未启动扫描。')
    if now() >= expires_at:
        raise control.Problem('指令已过期，未启动优选。')
    try:
        fd = os.open(str(request), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.close(fd)
    except FileExistsError:
        return 'N1 已有 {} 优选启动请求在排队，未重复提交。'.format(label)
    except OSError:
        raise control.Problem('N1 优选启动请求未提交，请稍后重试。') from None
    return '已向 N1 提交 {} 优选启动请求，完成后通过原机器人推送结果。测速直连；TG 推送走代理。'.format(label)
