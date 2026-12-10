"""Regression guards for first-party graphics controls."""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SETTINGS = ROOT / "src/graphics/settings.rs"
CARGO = ROOT / "Cargo.toml"
MAIN = ROOT / "src/main.rs"

REQUIRED = (
    "GraphicsSettings", "F10_GRAPHICS_MENU", "F3_PERFORMANCE",
    "CMD_VSYNC", "CMD_FPS_60", "CMD_UPSCALER_NATIVE",
    "CMD_UPSCALER_FSR", "CMD_UPSCALER_DLSS", "CMD_TEXTURE_ULTRA",
    "frame_generation", "resolution", "texture_quality", "gamma",
)

class FirstPartyGraphics(unittest.TestCase):
    def test_own_graphics_controller_is_present(self):
        text = SETTINGS.read_text(encoding="utf-8")
        for name in REQUIRED:
            with self.subTest(name=name):
                self.assertIn(name, text)

    def test_third_party_runtime_is_absent(self):
        self.assertFalse((ROOT / "reference/runtime/MiniXS").exists())
        self.assertNotIn("hivor_runtime", MAIN.read_text(encoding="utf-8"))
        self.assertNotIn("reference/runtime/MiniXS", CARGO.read_text(encoding="utf-8"))

    def test_existing_config_values_are_preserved(self):
        controls = (ROOT / "config/game/controls.ini").read_text(encoding="utf-8")
        options = (ROOT / "config/game/options.ini").read_text(encoding="utf-8")
        self.assertIn("vehicle_auto_center = 1", controls)
        for item in ("console = default", "stream_budget = default", "card_budget = default", "mouse_camera = direct"):
            self.assertIn(item, options)

if __name__ == "__main__":
    unittest.main()
