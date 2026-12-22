use gpui::WindowAppearance;
use rustgrid_config::ThemeSetting;

/// A per-connection environment colour, picked from the connection's right-click menu (参考
/// Navicat). It tints the connection's subtree in the tree and its tabs so a production
/// environment is hard to miss.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionColor {
    Red,
    Yellow,
    Green,
}

impl ConnectionColor {
    /// Every colour offered by the menu, in display order.
    pub const ALL: [ConnectionColor; 3] = [Self::Red, Self::Yellow, Self::Green];

    /// The stable id persisted in `settings.json`.
    pub const fn id(self) -> &'static str {
        match self {
            Self::Red => "red",
            Self::Yellow => "yellow",
            Self::Green => "green",
        }
    }

    /// Parse a persisted colour id; an unknown value means "no colour".
    pub fn from_id(value: &str) -> Option<Self> {
        match value {
            "red" => Some(Self::Red),
            "yellow" => Some(Self::Yellow),
            "green" => Some(Self::Green),
            _ => None,
        }
    }

    /// The solid accent for this colour, resolved against the active theme so it reads correctly
    /// in both light and dark mode. The hues are a true red / yellow / green (not the amber
    /// "warning" tone), so the environment colour is unambiguous.
    pub fn accent(self, theme: Theme) -> u32 {
        let dark = theme.is_dark();
        match self {
            Self::Red if dark => 0xf87171,
            Self::Red => 0xdc2626,
            Self::Yellow if dark => 0xfacc15,
            Self::Yellow => 0xeab308,
            Self::Green if dark => 0x4ade80,
            Self::Green => 0x16a34a,
        }
    }

    /// A translucent background of this colour, as an `rgba` value (`0xRRGGBBAA`). Laid over the
    /// theme's own background it gives the pastel Navicat paints behind a connection.
    pub fn tint(self, theme: Theme, alpha: u32) -> u32 {
        (self.accent(theme) << 8) | (alpha & 0xff)
    }

    /// The i18n key of this colour's label.
    pub const fn label_key(self) -> &'static str {
        match self {
            Self::Red => "color.red",
            Self::Yellow => "color.yellow",
            Self::Green => "color.green",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Theme {
    pub window_bg: u32,
    pub titlebar_bg: u32,
    pub sidebar_bg: u32,
    pub editor_bg: u32,
    pub toolbar_bg: u32,
    pub header_bg: u32,
    pub row_alt_bg: u32,
    pub cell_edit_bg: u32,
    /// The fill behind a text match while the table grid's find bar is open.
    pub find_match_bg: u32,
    /// The fill behind the match the find bar currently points at.
    pub find_active_bg: u32,
    pub grid_selection_bg: u32,
    pub grid_selection_text: u32,
    pub dialog_bg: u32,
    pub dialog_face: u32,
    pub input_bg: u32,
    pub border: u32,
    pub grid_line: u32,
    pub text: u32,
    pub text_muted: u32,
    pub text_null: u32,
    pub button_bg: u32,
    pub button_hover_bg: u32,
    pub button_border: u32,
    pub button_default_border: u32,
    pub scroll_track: u32,
    pub scroll_thumb: u32,
    pub primary: u32,
    /// Brand accent used to brighten active state (selected main tab icon + label).
    pub brand: u32,
    /// Restrained brand tint used as the active main-tab background.
    pub brand_muted: u32,
    pub overlay: u32,
    pub tree_hover_bg: u32,
    pub tree_selected_bg: u32,
    pub tree_selected_text: u32,
    /// The connection tree's selected-row fill and text. More saturated than
    /// [`Theme::tree_selected_bg`] (which doubles as a subtle hover fill elsewhere), so a
    /// selected connection or database stays obvious over an environment-colour tint and while
    /// the pointer rests on the row.
    pub tree_active_bg: u32,
    pub tree_active_text: u32,
    pub chevron: u32,
    pub icon_connection: u32,
    pub icon_database: u32,
    pub icon_database_active: u32,
    pub icon_tables: u32,
    pub icon_views: u32,
    pub icon_functions: u32,
    /// Tint of the stored-procedure icon (the function icon reuses [`Theme::icon_functions`]).
    pub icon_procedure: u32,
    pub icon_sequences: u32,
    pub icon_queries: u32,
    pub icon_backups: u32,
    pub icon_users: u32,
    /// Tint of a connection-tree group's folder icon.
    pub icon_group: u32,
    /// A single table object (object list, table tabs, info pane). Kept in step with the
    /// connection tree's [`Theme::icon_tables`] so the same table keeps one colour everywhere.
    pub icon_table: u32,
    /// A single view object; kept in step with the connection tree's [`Theme::icon_views`].
    pub icon_view: u32,
    pub warning: u32,
    pub danger: u32,
    pub neutral: u32,
    /// SQL colors for the 选项 editor preview and other SQL snippets. They mirror gpui-kit's
    /// default highlight palette, which is also what the SQL editor and the DDL view paint with,
    /// so every SQL surface shares one set of colors.
    pub sql_keyword: u32,
    pub sql_string: u32,
    pub sql_number: u32,
    pub sql_comment: u32,
}

impl Theme {
    /// The light palette follows iOS system colours: a grouped `#F2F2F7` canvas, white cards,
    /// `#E5E5EA` separators, `#1C1C1E` text and the system blue `#007AFF` as the accent. The
    /// secondary/system hues (green `#34C759`, orange `#FF9500`, purple `#AF52DE`, red `#FF3B30`)
    /// keep database objects readable at a glance.
    pub const fn light() -> Self {
        Self {
            window_bg: 0xf2f2f7,
            titlebar_bg: 0xffffff,
            sidebar_bg: 0xffffff,
            editor_bg: 0xffffff,
            toolbar_bg: 0xffffff,
            header_bg: 0xf2f2f7,
            row_alt_bg: 0xfafafc,
            cell_edit_bg: 0xfff6d6,
            find_match_bg: 0xffe58f,
            find_active_bg: 0xffcc00,
            grid_selection_bg: 0x007aff,
            grid_selection_text: 0xffffff,
            dialog_bg: 0xffffff,
            dialog_face: 0xffffff,
            input_bg: 0xffffff,
            border: 0xe5e5ea,
            grid_line: 0xf0f0f5,
            text: 0x1c1c1e,
            text_muted: 0x8e8e93,
            text_null: 0xc7c7cc,
            button_bg: 0xffffff,
            button_hover_bg: 0xf2f2f7,
            button_border: 0xe5e5ea,
            button_default_border: 0xc7c7cc,
            scroll_track: 0xf2f2f7,
            scroll_thumb: 0xc7c7cc,
            primary: 0x007aff,
            brand: 0x007aff,
            brand_muted: 0xe5f1ff,
            overlay: 0x00000059,
            tree_hover_bg: 0xf2f2f7,
            tree_selected_bg: 0xe5f1ff,
            tree_selected_text: 0x1c1c1e,
            tree_active_bg: 0xd6e9ff,
            tree_active_text: 0x1c1c1e,
            chevron: 0xc7c7cc,
            icon_connection: 0x007aff,
            icon_database: 0x8e8e93,
            icon_database_active: 0x007aff,
            icon_tables: 0x34c759,
            icon_views: 0x007aff,
            icon_functions: 0xff9500,
            icon_procedure: 0xaf52de,
            icon_sequences: 0x5ac8fa,
            icon_queries: 0x30b0c7,
            icon_backups: 0xffcc00,
            icon_users: 0xff9500,
            icon_group: 0x8e8e93,
            icon_table: 0x34c759,
            icon_view: 0x007aff,
            warning: 0xff9500,
            danger: 0xff3b30,
            neutral: 0xc7c7cc,
            sql_keyword: 0x0055cc,
            sql_string: 0x1b7f3b,
            sql_number: 0xaf52de,
            sql_comment: 0x8e8e93,
        }
    }

    /// The dark palette is iOS dark mode: a true black canvas with `#1C1C1E` cards, `#2C2C2E`
    /// grouped surfaces, `#38383A` separators and the brighter system blue `#0A84FF`. Text is pure
    /// white on black (iOS uses `label`/`secondaryLabel` rather than grey-on-grey), and the object
    /// hues use the vivid dark-mode variants.
    pub const fn dark() -> Self {
        Self {
            window_bg: 0x000000,
            titlebar_bg: 0x1c1c1e,
            sidebar_bg: 0x1c1c1e,
            editor_bg: 0x1c1c1e,
            toolbar_bg: 0x1c1c1e,
            header_bg: 0x2c2c2e,
            row_alt_bg: 0x141416,
            cell_edit_bg: 0x3a3a1c,
            find_match_bg: 0xffd60a,
            find_active_bg: 0xffcc00,
            grid_selection_bg: 0x0a84ff,
            grid_selection_text: 0xffffff,
            dialog_bg: 0x1c1c1e,
            dialog_face: 0x1c1c1e,
            input_bg: 0x1c1c1e,
            border: 0x38383a,
            grid_line: 0x2c2c2e,
            text: 0xffffff,
            text_muted: 0x8e8e93,
            text_null: 0x636366,
            button_bg: 0x2c2c2e,
            button_hover_bg: 0x3a3a3c,
            button_border: 0x38383a,
            button_default_border: 0x48484a,
            scroll_track: 0x1c1c1e,
            scroll_thumb: 0x48484a,
            primary: 0x0a84ff,
            brand: 0x0a84ff,
            brand_muted: 0x123b5e,
            overlay: 0x000000a6,
            tree_hover_bg: 0x2c2c2e,
            tree_selected_bg: 0x123b5e,
            tree_selected_text: 0xffffff,
            tree_active_bg: 0x0a84ff,
            tree_active_text: 0xffffff,
            chevron: 0x636366,
            icon_connection: 0x0a84ff,
            icon_database: 0x8e8e93,
            icon_database_active: 0x30d158,
            icon_tables: 0x30d158,
            icon_views: 0x0a84ff,
            icon_functions: 0xff9f0a,
            icon_procedure: 0xbf5af2,
            icon_sequences: 0x64d2ff,
            icon_queries: 0x40c8e0,
            icon_backups: 0xffd60a,
            icon_users: 0xff9f0a,
            icon_group: 0x8e8e93,
            icon_table: 0x30d158,
            icon_view: 0x0a84ff,
            warning: 0xff9f0a,
            danger: 0xff453a,
            neutral: 0x48484a,
            sql_keyword: 0x64b5ff,
            sql_string: 0x7de08a,
            sql_number: 0xd9b8ff,
            sql_comment: 0x8e8e93,
        }
    }

    pub fn resolve(setting: ThemeSetting, appearance: WindowAppearance) -> Self {
        match setting {
            ThemeSetting::Light => Self::light(),
            ThemeSetting::Dark => Self::dark(),
            ThemeSetting::System => match appearance {
                WindowAppearance::Light | WindowAppearance::VibrantLight => Self::light(),
                WindowAppearance::Dark | WindowAppearance::VibrantDark => Self::dark(),
            },
        }
    }

    /// Whether this palette is the dark one, used to keep gpui-kit's theme in lockstep.
    pub fn is_dark(&self) -> bool {
        self.window_bg == Self::dark().window_bg
    }
}
