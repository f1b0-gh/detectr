"""Owned fixture lifecycle and budget tests; no Docker services needed."""
import os
from pathlib import Path
import tempfile
import unittest
import qualification_support as q

class Support(unittest.TestCase):
    def test_owned_directory_and_budget_boundaries(self):
        with tempfile.TemporaryDirectory(dir=os.environ.get('DETECTR_TEST_ROOT','/tmp/detectr')) as name:
            path=Path(name)
            self.assertEqual(q.owned_directory(path,empty=True),path)
            (path/'data').write_bytes(b'1234')
            self.assertEqual(q.local_bytes(path),4)
            with self.assertRaises(ValueError):q.owned_directory(path,empty=True)
            q.require_budget(4,4)
            for used,budget in [(5,4),(-1,4),(0,0)]:
                with self.assertRaises(ValueError):q.require_budget(used,budget)
            (path/'link').symlink_to('/tmp')
            with self.assertRaises(ValueError):q.local_bytes(path)
            with self.assertRaises(ValueError):q.owned_directory(path/'link')

if __name__=='__main__':unittest.main()
