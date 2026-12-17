use iced::widget::container::{transparent, Catalog, Style, StyleFn};
use iced::Background;

use super::Theme;

impl Catalog for Theme {
    type Class<'a> = StyleFn<'a, Self>;

    fn default<'a>() -> Self::Class<'a> {
        Box::new(transparent)
    }

    fn style(&self, class: &Self::Class<'_>) -> Style {
        class(self)
    }
}

pub fn background(theme: &Theme) -> Style {
    Style {
        background: Some(Background::Color(theme.colors.general.background)),
        ..Default::default()
    }
}

#[allow(unused)]
pub fn debug(theme: &Theme) -> Style {
    Style {
        background: Some(Background::Color(iced::Color::WHITE)),
        border: iced::Border::default().color(iced::color!(0xFF0000)),
        ..Default::default()
    }
}

pub fn foreground(theme: &Theme) -> Style {
    Style {
        background: Some(Background::Color(theme.colors.general.foreground)),
        ..Default::default()
    }
}

pub fn foreground_rounded(theme: &Theme) -> Style {
    Style {
        background: Some(Background::Color(theme.colors.general.foreground)),
        border: iced::Border {
            radius: 25.0.into(),
            ..Default::default()
        },
        ..Default::default()
    }
}

pub fn border(theme: &Theme) -> Style {
    Style {
        background: Some(Background::Color(theme.colors.general.background)),
        ..Default::default()
    }
}

pub fn custom(color: iced::Color) -> Box<dyn Fn(&Theme) -> Style> {
    Box::new(move |_theme: &Theme| Style {
        background: Some(Background::Color(color)),
        ..Default::default()
    })
}

pub fn border_grey(theme: &Theme) -> Style {
    Style {
        background: Some(Background::Color(theme.colors.general.background)),
        border: iced::Border {
            color: theme.colors.text.secondary,
            width: 1.0,
            radius: 8.0.into(),
        },
        ..Default::default()
    }
}

/// Surface tokens for the new single-sidebar shell.
pub fn shell_rail(theme: &Theme) -> Style {
    Style {
        background: Some(Background::Color(theme.colors.shell.rail)),
        border: iced::Border {
            color: theme.colors.shell.line,
            width: 1.0,
            ..Default::default()
        },
        ..Default::default()
    }
}

/// The Cube sidebar's fill, without an outline: its only edge is the quiet
/// rule beside it ([`super::rule::quiet`]).
pub fn shell_sidebar(theme: &Theme) -> Style {
    Style {
        background: Some(Background::Color(theme.colors.shell.rail)),
        ..Default::default()
    }
}

pub fn shell_menu(theme: &Theme) -> Style {
    Style {
        background: Some(Background::Color(theme.colors.shell.panel)),
        border: iced::Border {
            color: theme.colors.shell.line,
            width: 1.0,
            radius: 10.0.into(),
        },
        ..Default::default()
    }
}
