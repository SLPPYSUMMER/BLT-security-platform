from unittest.mock import patch

from django.test import TestCase

from website.cache.cve_cache import CVECache
from website.utils import format_cve_id, is_valid_cve_id, search_cve_database


class CVEValidationTest(TestCase):
    def test_format_cve_id_valid(self):
        self.assertEqual(format_cve_id("CVE-2021-44228"), "CVE-2021-44228")
        self.assertEqual(format_cve_id("cve-2021-44228"), "CVE-2021-44228")
        self.assertEqual(format_cve_id("CVE-2022-12345"), "CVE-2022-12345")

    def test_format_cve_id_already_formatted(self):
        self.assertEqual(format_cve_id("CVE-2021-44228"), "CVE-2021-44228")

    def test_is_valid_cve_id_valid(self):
        self.assertTrue(is_valid_cve_id("CVE-2021-44228"))
        self.assertTrue(is_valid_cve_id("CVE-2020-1472"))

    def test_is_valid_cve_id_invalid_format(self):
        self.assertFalse(is_valid_cve_id("2021-44228"))
        self.assertFalse(is_valid_cve_id("CVE-21-44228"))
        self.assertFalse(is_valid_cve_id("CVE-2021-442"))
        self.assertFalse(is_valid_cve_id("INVALID"))
        self.assertFalse(is_valid_cve_id(""))


class CVESearchTest(TestCase):
    @patch("website.utils.requests.get")
    def test_search_cve_database_by_id(self, mock_get):
        mock_response = Mock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            "resultsPerPage": 1,
            "result": {
                "CVE_data_meta": {
                    "ID": "CVE-2021-44228"
                },
                "description": {
                    "description_data": [
                        {
                            "value": "Log4j remote code execution vulnerability"
                        }
                    ]
                }
            }
        }
        mock_get.return_value = mock_response

        result = search_cve_database("CVE-2021-44228")
        self.assertIn("CVE-2021-44228", result)
        self.assertIn("Log4j", result)

    @patch("website.utils.requests.get")
    def test_search_cve_database_not_found(self, mock_get):
        mock_response = Mock()
        mock_response.status_code = 404
        mock_get.return_value = mock_response

        result = search_cve_database("CVE-9999-99999")
        self.assertEqual(result, "CVE not found")


class CVECacheTest(TestCase):
    def setUp(self):
        self.cache = CVECache()

    def test_cache_initialization(self):
        self.assertIsNotNone(self.cache._cache)
        self.assertEqual(len(self.cache._cache), 0)

    def test_cache_set_and_get(self):
        test_data = {"id": "CVE-2021-44228", "description": "Log4j vulnerability"}
        self.cache.set("CVE-2021-44228", test_data)
        result = self.cache.get("CVE-2021-44228")
        self.assertEqual(result, test_data)

    def test_cache_miss(self):
        result = self.cache.get("CVE-9999-99999")
        self.assertIsNone(result)

    def test_cache_clear(self):
        test_data = {"id": "CVE-2021-44228"}
        self.cache.set("CVE-2021-44228", test_data)
        self.cache.clear()
        self.assertEqual(len(self.cache._cache), 0)

    def test_cache_ttl(self):
        test_data = {"id": "CVE-2021-44228"}
        self.cache.set("CVE-2021-44228", test_data, ttl=60)
        result = self.cache.get("CVE-2021-44228")
        self.assertEqual(result, test_data)