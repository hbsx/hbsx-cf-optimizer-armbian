from pathlib import Path
from types import SimpleNamespace
import tempfile
import sys
import unittest
from unittest.mock import Mock

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'linux'))
import manual_proxy_scan as manual


class ManualScanTests(unittest.TestCase):
    def runner(self, args, **kwargs):
        active = args[-1] == 'cf-optimizer-fd-request.path'
        return SimpleNamespace(returncode=0 if active else 3, stdout='active\n' if active else 'inactive\n')

    def test_only_fixed_empty_ram_request_and_duplicate_is_idempotent(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)/'fdscan.request'
            self.assertIn('提交',manual.request_scan(200,request=path,runner=self.runner,now=lambda:100))
            self.assertEqual(path.read_bytes(),b'')
            self.assertIn('未重复',manual.request_scan(200,request=path,runner=self.runner,now=lambda:100))
            self.assertEqual(list(Path(folder).iterdir()),[path])

    def test_expired_busy_or_missing_dispatcher_never_start_scan(self):
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/'fdscan.request';runner=Mock()
            with self.assertRaises(manual.control.Problem):
                manual.request_scan(99,request=path,runner=runner,now=lambda:100)
            runner.assert_not_called()
            busy=Mock(return_value=SimpleNamespace(returncode=0,stdout='activating\n'))
            self.assertIn('已有优选',manual.request_scan(200,request=path,runner=busy,now=lambda:100))
            missing=Mock(return_value=SimpleNamespace(returncode=3,stdout='inactive\n'))
            with self.assertRaises(manual.control.Problem):
                manual.request_scan(200,request=path,runner=missing,now=lambda:100)
            self.assertFalse(path.exists())

    def test_cf_request_uses_its_fixed_dispatcher_and_empty_marker(self):
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/'cfscan.request'
            def runner(args,**kwargs):
                active=args[-1]=='cf-optimizer-cf-request.path'
                return SimpleNamespace(returncode=0 if active else 3,stdout='active\n' if active else 'inactive\n')
            reply=manual.request_scan(200,request=path,runner=runner,now=lambda:100,kind='cf')
            self.assertIn('CF 官方',reply);self.assertEqual(path.read_bytes(),b'')
            self.assertIn('未重复',manual.request_scan(200,request=path,runner=runner,now=lambda:100,kind='cf'))

    def test_running_official_scan_blocks_both_manual_types(self):
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/'request'
            def runner(args,**kwargs):
                active=args[-1]=='cf-optimizer-official.service'
                return SimpleNamespace(returncode=0 if active else 3,stdout='activating\n' if active else 'inactive\n')
            for kind in ['cf','fd']:
                self.assertIn('已有优选',manual.request_scan(200,request=path,runner=runner,now=lambda:100,kind=kind))
            self.assertFalse(path.exists())

    def test_unknown_scan_kind_is_rejected_before_service_or_file_access(self):
        runner=Mock()
        with self.assertRaises(manual.control.Problem):
            manual.request_scan(200,runner=runner,kind='other')
        runner.assert_not_called()
