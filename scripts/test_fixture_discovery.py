"""Fixture ownership regressions, without Docker or PyIceberg services."""
import json
import os
from pathlib import Path
import unittest
from unittest.mock import patch

import qualification_support as q

class Discovery(unittest.TestCase):
    def setUp(self):
        self.url = "http://192.0.2.2:5000/v1/namespaces/logs/tables/events"
        self.inventory = {
            "antalya-rs-owned": {"bearer": {}, "rsigma-ice-owned": {}},
            "rsigma-ice-owned-catalog": {"rsigma-ice-owned": {"IPAddress": "192.0.2.2"}},
            "rsigma-ice-owned-s3": {"rsigma-ice-owned": {"IPAddress": "192.0.2.3"}},
        }

    def inspect(self, args):
        # Any global listing or inspection of unrelated objects fails this oracle.
        self.assertEqual(args[:2], ["docker", "inspect"])
        self.assertEqual(args[3:], ["--format", "{{json .NetworkSettings.Networks}}"])
        return json.dumps(self.inventory[args[2]])

    def discover(self, owner="antalya-rs-owned"):
        with patch.dict(os.environ, {"ANTALYA_TEST_CONTAINER": owner}), \
                patch.object(q, "run", side_effect=self.inspect):
            return q.owned_s3_host(self.url)

    def test_uses_only_the_callers_fixture(self):
        self.assertEqual(self.discover(), "192.0.2.3")

    def test_unowned_caller_is_refused_before_docker(self):
        with patch.object(q, "run") as run, \
                patch.dict(os.environ, {"ANTALYA_TEST_CONTAINER": "production"}):
            with self.assertRaises(ValueError):
                q.owned_s3_host(self.url)
            run.assert_not_called()

    def test_ambiguous_fixture_network_is_refused(self):
        self.inventory["antalya-rs-owned"]["rsigma-ice-another"] = {}
        with self.assertRaises(ValueError):
            self.discover()

    def test_foreign_catalog_is_refused(self):
        self.url = self.url.replace("192.0.2.2", "192.0.2.99")
        with self.assertRaises(ValueError):
            self.discover()

    def test_s3_must_share_the_owned_network_and_have_an_address(self):
        for networks in [{"foreign": {"IPAddress": "192.0.2.3"}},
                         {"rsigma-ice-owned": {"IPAddress": ""}}]:
            with self.subTest(networks=networks):
                self.inventory["rsigma-ice-owned-s3"] = networks
                with self.assertRaises(ValueError):
                    self.discover()


if __name__ == "__main__":
    unittest.main()
