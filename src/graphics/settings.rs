//! First-party graphics preferences and native menu command contract.
//! None of these structures depends on another port's runtime.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Upscaler { Native, Fsr, Dlss }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextureQuality { Low, Medium, High, Ultra }

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct GraphicsSettings {
    pub resolution: (u32, u32),
    pub vsync: bool,
    pub fps_limit: u32,
    pub upscaler: Upscaler,
    pub texture_quality: TextureQuality,
    pub frame_generation: bool,
    pub reflex: bool,
    pub taa: bool,
    pub motion_blur: bool,
    pub gamma: f32,
    pub perf_visible: bool,
}

impl Default for GraphicsSettings {
    fn default() -> Self {
        Self {
            resolution: (1280, 720),
            vsync: true,
            fps_limit: 0,
            upscaler: Upscaler::Native,
            texture_quality: TextureQuality::High,
            frame_generation: false,
            reflex: false,
            taa: true,
            motion_blur: false,
            gamma: 1.0,
            perf_visible: false,
        }
    }
}

pub const F10_GRAPHICS_MENU: u16 = 0x79;
pub const F3_PERFORMANCE: u16 = 0x72;
pub const CMD_VSYNC: u16 = 1001;
pub const CMD_FPS_30: u16 = 1002;
pub const CMD_FPS_60: u16 = 1003;
pub const CMD_FPS_120: u16 = 1004;
pub const CMD_FPS_UNLIMITED: u16 = 1005;
pub const CMD_UPSCALER_NATIVE: u16 = 1010;
pub const CMD_UPSCALER_FSR: u16 = 1011;
pub const CMD_UPSCALER_DLSS: u16 = 1012;
pub const CMD_TEXTURE_LOW: u16 = 1020;
pub const CMD_TEXTURE_MEDIUM: u16 = 1021;
pub const CMD_TEXTURE_HIGH: u16 = 1022;
pub const CMD_TEXTURE_ULTRA: u16 = 1023;

impl GraphicsSettings {
    /// Native D3D12 implements VSync and FPS control. More advanced
    /// choices remain preferences until first-party shader/asset integration.
    pub fn apply_menu_command(&mut self, command: u16) -> bool {
        match command {
            CMD_VSYNC => self.vsync = !self.vsync,
            CMD_FPS_30 => self.fps_limit = 30,
            CMD_FPS_60 => self.fps_limit = 60,
            CMD_FPS_120 => self.fps_limit = 120,
            CMD_FPS_UNLIMITED => self.fps_limit = 0,
            CMD_UPSCALER_NATIVE => self.upscaler = Upscaler::Native,
            CMD_UPSCALER_FSR => self.upscaler = Upscaler::Fsr,
            CMD_UPSCALER_DLSS => self.upscaler = Upscaler::Dlss,
            CMD_TEXTURE_LOW => self.texture_quality = TextureQuality::Low,
            CMD_TEXTURE_MEDIUM => self.texture_quality = TextureQuality::Medium,
            CMD_TEXTURE_HIGH => self.texture_quality = TextureQuality::High,
            CMD_TEXTURE_ULTRA => self.texture_quality = TextureQuality::Ultra,
            _ => return false,
        }
        true
    }

    pub fn set_resolution(&mut self, width: u32, height: u32) -> Result<(), &'static str> {
        if !(320..=7680).contains(&width) || !(240..=4320).contains(&height) {
            return Err("Invalid native output size");
        }
        self.resolution = (width, height);
        Ok(())
    }

    /// Reads known options while leaving unrelated original game fields alone.
    pub fn from_ini(text: &str) -> Self {
        let mut settings = Self::default();
        for original_line in text.lines() {
            let line = original_line.split(['#', ';']).next().unwrap_or("").trim();
            let Some((key, value)) = line.split_once('=') else { continue };
            let value = value.trim();
            match key.trim().to_ascii_lowercase().as_str() {
                "vsync" => settings.vsync = value != "0" && !value.eq_ignore_ascii_case("off"),
                "fps_limit" | "frame_rate" => {
                    if let Ok(v) = value.parse::<u32>() {
                        if v == 0 || (20..=240).contains(&v) { settings.fps_limit = v; }
                    }
                }
                "texture_detail" => {
                    settings.texture_quality = match value.to_ascii_lowercase().as_str() {
                        "low" => TextureQuality::Low,
                        "medium" => TextureQuality::Medium,
                        "ultra" => TextureQuality::Ultra,
                        _ => TextureQuality::High,
                    };
                }
                "upscaler" => {
                    settings.upscaler = match value.to_ascii_lowercase().as_str() {
                        "fsr" => Upscaler::Fsr,
                        "dlss" => Upscaler::Dlss,
                        _ => Upscaler::Native,
                    };
                }
                "resolution" => {
                    if let Some((width, height)) = value.split_once('x') {
                        if let (Ok(w), Ok(h)) = (width.trim().parse(), height.trim().parse()) {
                            let _ = settings.set_resolution(w, h);
                        }
                    }
                }
                "frame_generation" => settings.frame_generation = value == "1",
                "reflex" => settings.reflex = value == "1",
                "taa" => settings.taa = value != "0",
                "motion_blur" => settings.motion_blur = value == "1",
                "gamma" => {
                    if let Ok(v) = value.parse::<f32>() {
                        if v.is_finite() && (0.5..=2.5).contains(&v) { settings.gamma = v; }
                    }
                }
                _ => {}
            }
        }
        settings
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_commands_control_vsync_and_fps() {
        let mut s = GraphicsSettings::default();
        assert_eq!(F10_GRAPHICS_MENU, 0x79);
        assert_eq!(F3_PERFORMANCE, 0x72);
        assert!(s.apply_menu_command(CMD_VSYNC));
        assert!(!s.vsync);
        assert!(s.apply_menu_command(CMD_FPS_60));
        assert_eq!(s.fps_limit, 60);
    }
    #[test]
    fn upscaler_and_texture_preferences_are_independent() {
        let mut s = GraphicsSettings::default();
        assert!(s.apply_menu_command(CMD_UPSCALER_FSR));
        assert_eq!(s.upscaler, Upscaler::Fsr);
        assert!(s.apply_menu_command(CMD_TEXTURE_ULTRA));
        assert_eq!(s.texture_quality, TextureQuality::Ultra);
    }
    #[test]
    fn config_parser_leaves_unrelated_keys_unmodified() {
        let s = GraphicsSettings::from_ini("console=default\nstream_budget=default\nvsync=0\nresolution=1920x1080\n");
        assert!(!s.vsync);
        assert_eq!(s.resolution, (1920, 1080));
    }
    #[test]
    fn invalid_input_is_rejected() {
        let mut s = GraphicsSettings::default();
        assert!(s.set_resolution(0, 700).is_err());
        assert!(!s.apply_menu_command(99));
    }
}
