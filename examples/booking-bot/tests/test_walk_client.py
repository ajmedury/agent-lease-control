import io
import json
import unittest
from unittest.mock import patch

from walk_client import CustomerSession, WalkClient


class WalkClientTest(unittest.TestCase):
    def test_schedule_and_inbox_use_separate_credentials_and_authenticated_subject(self):
        client = WalkClient("https://control.example.test", "acme",
                            manager_token="manager-test", inbox_token="inbox-test")
        session = CustomerSession("acme", "customer-one")
        with patch.object(client._http, "open", side_effect=[
            io.BytesIO(b'{"id":"job"}'), io.BytesIO(b'{"items":[]}'),
        ]) as send:
            self.assertEqual(client.schedule(session, "friday", venue="cafe", occurrences=[]), {"id": "job"})
            self.assertEqual(client.handoffs(session, "friday"), [])
            create, read = [call.args[0] for call in send.call_args_list]
            self.assertEqual(create.get_method(), "PUT")
            self.assertEqual(create.get_header("Authorization"), "Bearer manager-test")
            self.assertEqual(json.loads(create.data)["customer_id"], session.customer_id)
            self.assertEqual(read.get_header("Authorization"), "Bearer inbox-test")
            self.assertEqual(read.get_header("X-booking-customer"), session.customer_id)
            self.assertTrue(read.full_url.endswith("/acme/scheduled-jobs/friday/handoffs"))

    def test_rejects_cross_tenant_and_invalid_job_before_network_call(self):
        client = WalkClient("https://control.example.test", "acme",
                            manager_token="manager-test", inbox_token="inbox-test")
        with patch.object(client._http, "open") as send:
            for session, key in [(CustomerSession("beta", "customer-one"), "friday"),
                                 (CustomerSession("acme", "customer-one"), "../friday")]:
                with self.assertRaises(ValueError):
                    client.handoffs(session, key)
            send.assert_not_called()
