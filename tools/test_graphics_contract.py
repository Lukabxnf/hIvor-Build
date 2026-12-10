"""Regression guards for existing graphics and control menu."""
import hashlib
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "reference/runtime/MiniXS"
SETTINGS = SOURCE / "crates/larp-game/src/settings.rs"
MENU = SOURCE / "crates/larp-hle/src/settings.rs"
OVERLAY = SOURCE / "crates/larp-gpu/src/overlay.rs"
PERFORMANCE = SOURCE / "crates/larp-gpu/src/overlay/perf.rs"

REQUIRED_KEYS = {
    "language", "resolution", "frame_rate", "upscaler", "upscaler_mode",
    "frame_generation", "frame_generator", "reflex", "texture_detail",
    "taa", "motion_blur", "gamma", "sync_interval"
}
CONFIG_SHA256 = {
    "controls.ini": "9ab4facf713bc960cd95c5f8c25192c0ecef0d7a487d4e74b6f9bb9611f57e5f",
    "options.ini": "d6b3924ead395ac5a03887154ed499ad2e957cebdaf1d8ace05362df97391a93",
}


class GraphicsMenu(unittest.TestCase):
    def test_graphics_options_still_exposed(self):
        s = SETTINGS.read_text(encoding="utf-8")
        keys = set(re.findall(r'key:\s*"([^"]+)"', s))
        self.assertTrue(REQUIRED_KEYS.issubset(keys), sorted(REQUIRED_KEYS - keys))

    def test_live_menu_and_gpu_overlay_sources_exist(self):
        self.assertIn("F10", MENU.read_text(encoding="utf-8"))
        self.assertIn("pub fn load", MENU.read_text(encoding="utf-8"))
        self.assertIn("pub fn hooked", MENU.read_text(encoding="utf-8"))
        self.assertIn("pub(crate) use copy::record", OVERLAY.read_text(encoding="utf-8"))
        self.assertIn("F3", PERFORMANCE.read_text(encoding="utf-8"))

    def test_existing_user_profiles_preserved_byte_for_byte(self):
        for name, expected in CONFIG_SHA256.items():
            actual = hashlib.sha256((ROOT / "config/game" / name).read_bytes()).hexdigest()
            self.assertEqual(actual, expected, name)


if __name__ == "__main__":
    unittest.main()
