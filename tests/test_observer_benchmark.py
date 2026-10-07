import unittest
from unittest.mock import MagicMock, patch

from scripts.run_linux_observer_matrix import UnixHTTPConnection
from scripts.run_observer_benchmark import call


class BenchmarkTransportTests(unittest.TestCase):
    def test_unix_transport_respects_timeout(self):
        connection = UnixHTTPConnection("/run/test/worker.sock", timeout=30)
        self.assertEqual(connection.timeout, 30)
        self.assertEqual(connection.socket_path, "/run/test/worker.sock")

    @patch("scripts.run_observer_benchmark.UnixHTTPConnection")
    def test_post_body_is_sent_unchanged_to_unix_worker(self, constructor):
        connection = constructor.return_value
        response = connection.getresponse.return_value
        response.status = 200
        response.read.return_value = b'{"result":"ok"}'
        duration, body = call("http://localhost/v1/chat/completions?q=1", "/run/test/worker.sock", {"model": "test"})
        constructor.assert_called_once_with("/run/test/worker.sock", timeout=30)
        connection.request.assert_called_once_with("POST", "/v1/chat/completions?q=1", body=b'{"model":"test"}', headers={"Content-Type": "application/json"})
        connection.close.assert_called_once()
        self.assertEqual(body, {"result": "ok"})
        self.assertGreaterEqual(duration, 0)
        response.read.assert_called_once_with(2 * 1024 * 1024 + 1)

    @patch("scripts.run_observer_benchmark.UnixHTTPConnection")
    def test_malformed_or_rejected_response_closes_connection(self, constructor):
        for status, raw in ((503, b'{}'), (200, b'{"duplicate":1,"duplicate":2}')):
            connection = MagicMock()
            constructor.return_value = connection
            connection.getresponse.return_value.status = status
            connection.getresponse.return_value.read.return_value = raw
            with self.subTest(status=status), self.assertRaises(ValueError):
                call("http://localhost/safe", "/run/test/worker.sock")
            connection.close.assert_called_once()
