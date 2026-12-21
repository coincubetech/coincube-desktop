use coincube_ui::locale::{copy as localized_copy, language, Language, Text as CopyText};
use coincube_ui::localized_format;
use iced::widget::canvas::{self, Frame, Geometry, Path, Stroke};
use iced::widget::{Column, Row, Space};
use iced::{Alignment, Color, Length, Point, Rectangle};

use coincube_ui::component::{card, text::*};
use coincube_ui::theme;
use coincube_ui::widget::{Button, Element, ProgressBar};

use crate::app::cache;
use crate::app::menu::Menu;
use crate::app::view::dashboard;
use crate::app::view::message::*;
use crate::services::coincube::{DownloadStats, StatsPeriod, TimeseriesPoint};

const DOWNLOAD_GOAL: u32 = 1_000_000;

#[cfg(test)]
mod coverage_tests;

#[allow(clippy::too_many_arguments)]
pub fn install_stats_section<'a>(
    menu: &'a Menu,
    cache: &'a cache::Cache,
    download_stats: Option<&'a DownloadStats>,
    today_count: Option<u32>,
    timeseries: Option<&'a [TimeseriesPoint]>,
    period: StatsPeriod,
    loading: bool,
    error: Option<&'a str>,
) -> Element<'a, Message> {
    let refresh_msg = Message::Settings(SettingsMessage::InstallStats(
        InstallStatsViewMessage::Refresh,
    ));

    let header_row = Row::new()
        .align_y(Alignment::Center)
        .push(super::header(
            CopyText::InstallerDownloads.get(),
            SettingsMessage::InstallStatsSection,
        ))
        .push(Space::new().width(Length::Fill))
        .push(
            Button::new(text("Refresh").size(13).bold())
                .padding([6, 16])
                .style(theme::button::transparent_border)
                .on_press_maybe(if loading {
                    None
                } else {
                    Some(refresh_msg.clone())
                }),
        );

    let mut col = Column::new()
        .spacing(20)
        .push(header_row)
        .width(Length::Fill);

    if let Some(err) = error {
        col = col.push(
            Row::new()
                .spacing(10)
                .align_y(Alignment::Center)
                .push(
                    card::warning(coincube_ui::locale::notice(err.to_string())).width(Length::Fill),
                )
                .push(
                    Button::new(text(localized_copy("Retry")).size(13).bold())
                        .padding([6, 16])
                        .style(theme::button::transparent_border)
                        .on_press(refresh_msg),
                ),
        );
    }

    col = col.push(downloads_card(download_stats, today_count, loading));
    col = col.push(chart_card(timeseries, period, loading, |p| {
        Message::Settings(SettingsMessage::InstallStats(
            InstallStatsViewMessage::PeriodChanged(p),
        ))
    }));

    dashboard(menu, cache, col)
}

/// Total installer downloads against the goal, with today's count. Shared by
/// Cube Settings and App Preferences › About.
pub fn downloads_card<'a, M: 'a>(
    stats: Option<&'a DownloadStats>,
    today_count: Option<u32>,
    loading: bool,
) -> Element<'a, M> {
    let today_label = match today_count {
        Some(n) => localized_format!(
            "+{} installer downloads today",
            "+{} descargas de instaladores hoy",
            n
        ),
        None if loading => localized_copy("Loading…").to_string(),
        None => "—".to_string(),
    };

    let inner = Column::new().spacing(8).push(
        text(CopyText::TotalInstallerDownloads.get())
            .size(11)
            .style(theme::text::secondary),
    );

    let inner = if let Some(s) = stats {
        let total = s.total;
        let raw_pct = if DOWNLOAD_GOAL > 0 {
            total as f64 / DOWNLOAD_GOAL as f64
        } else {
            0.0
        };
        let bar_pct = (raw_pct as f32).clamp(0.0, 1.0);
        inner
            .push(text(format_count(total)).size(38).bold())
            .push(
                text(localized_format!(
                    "of {} installer downloads",
                    "de {} descargas de instaladores",
                    format_count(DOWNLOAD_GOAL)
                ))
                .size(13)
                .style(theme::text::secondary),
            )
            .push(Space::new().height(Length::Fixed(4.0)))
            .push(ProgressBar::new(0.0..=1.0, bar_pct))
            .push(
                Row::new().push(Space::new().width(Length::Fill)).push(
                    text(localized_format!(
                        "{:.2}% of goal",
                        "{:.2}% del objetivo",
                        raw_pct * 100.0
                    ))
                    .size(12)
                    .style(theme::text::secondary),
                ),
            )
    } else {
        inner.push(
            text(if loading {
                localized_copy("Loading…")
            } else {
                "—"
            })
            .size(38)
            .bold()
            .style(theme::text::secondary),
        )
    };

    let today_row = Row::new()
        .align_y(Alignment::Center)
        .push(Space::new().width(Length::Fill))
        .push(text(today_label).size(14).style(theme::text::secondary))
        .push(Space::new().width(Length::Fill));

    // Drawn on the page and inside the panel-filled Preferences sheet: keeps its outline (R4).
    card::outlined(Column::new().spacing(10).push(inner).push(today_row))
        .width(Length::Fill)
        .into()
}

/// The cumulative installer downloads line chart with its Day/Week/Month/Year selector;
/// `on_period` builds the message a period button sends.
pub fn chart_card<'a, M: Clone + 'static>(
    timeseries: Option<&'a [TimeseriesPoint]>,
    period: StatsPeriod,
    loading: bool,
    on_period: impl Fn(StatsPeriod) -> M,
) -> Element<'a, M> {
    card::outlined(
        Column::new()
            .spacing(12)
            .push(timeseries_plot(timeseries, loading))
            .push(timeseries_period_buttons(period, on_period)),
    )
    .width(Length::Fill)
    .into()
}

pub(crate) fn timeseries_plot<'a, M: 'static>(
    timeseries: Option<&'a [TimeseriesPoint]>,
    loading: bool,
) -> Element<'a, M> {
    if loading && timeseries.is_none() {
        Row::new()
            .push(Space::new().width(Length::Fill))
            .push(
                text(localized_copy("Loading…"))
                    .size(13)
                    .style(theme::text::secondary),
            )
            .push(Space::new().width(Length::Fill))
            .height(Length::Fixed(160.0))
            .into()
    } else if let Some(points) = timeseries {
        if points.is_empty() {
            Row::new()
                .push(Space::new().width(Length::Fill))
                .push(
                    text(localized_copy("No data"))
                        .size(13)
                        .style(theme::text::secondary),
                )
                .push(Space::new().width(Length::Fill))
                .height(Length::Fixed(160.0))
                .into()
        } else {
            let chart = LineChart {
                points: points.to_vec(),
                language: language(),
            };
            canvas::Canvas::new(chart)
                .width(Length::Fill)
                .height(Length::Fixed(160.0))
                .into()
        }
    } else {
        Space::new().height(Length::Fixed(160.0)).into()
    }
}

pub(crate) fn timeseries_period_buttons<M: Clone + 'static>(
    period: StatsPeriod,
    on_period: impl Fn(StatsPeriod) -> M,
) -> Row<'static, M, coincube_ui::theme::Theme> {
    Row::new()
        .spacing(8)
        .push(period_btn(StatsPeriod::Day, period, &on_period))
        .push(period_btn(StatsPeriod::Week, period, &on_period))
        .push(period_btn(StatsPeriod::Month, period, &on_period))
        .push(period_btn(StatsPeriod::Year, period, &on_period))
}

fn period_btn<M: Clone + 'static>(
    p: StatsPeriod,
    current: StatsPeriod,
    on_period: &impl Fn(StatsPeriod) -> M,
) -> Element<'static, M> {
    let is_active = p == current;
    Button::new(text(p.label()).size(13).bold().style(if is_active {
        theme::text::primary
    } else {
        theme::text::secondary
    }))
    .padding([6, 16])
    .style(if is_active {
        theme::button::primary
    } else {
        theme::button::transparent_border
    })
    .on_press(on_period(p))
    .into()
}

pub(crate) fn format_count(n: u32) -> String {
    format_count_u64(u64::from(n))
}

fn format_count_u64(n: u64) -> String {
    let s = n.to_string();
    let mut result = String::new();
    for (i, ch) in s.chars().rev().enumerate() {
        if i > 0 && i % 3 == 0 {
            result.push(' ');
        }
        result.push(ch);
    }
    result.chars().rev().collect()
}

struct LineChart {
    points: Vec<TimeseriesPoint>,
    language: Language,
}

impl<M> canvas::Program<M, coincube_ui::theme::Theme> for LineChart {
    type State = ();

    fn draw(
        &self,
        _state: &Self::State,
        renderer: &iced::Renderer,
        theme: &coincube_ui::theme::Theme,
        bounds: Rectangle,
        _cursor: iced::mouse::Cursor,
    ) -> Vec<Geometry<iced::Renderer>> {
        let mut frame = Frame::new(renderer, bounds.size());

        if self.points.is_empty() {
            return vec![frame.into_geometry()];
        }

        let is_light = theme.mode == coincube_ui::theme::palette::ThemeMode::Light;

        // Theme-aware colors for the chart
        let (grid_color, label_color, line_color, fill_color) = chart_palette(is_light);
        let dot_color = line_color;

        let pad_left = 38.0_f32;
        let pad_right = 10.0_f32;
        let pad_top = 10.0_f32;
        let pad_bottom = 24.0_f32;

        let w = bounds.width - pad_left - pad_right;
        let h = bounds.height - pad_top - pad_bottom;

        let min_val = self.points.iter().map(|p| p.count).min().unwrap_or(0);
        let max_val = self.points.iter().map(|p| p.count).max().unwrap_or(1);
        let axis = CountAxis::from_counts(min_val, max_val);
        let range = axis.range() as f64;

        let n = self.points.len();

        let map_x = |i: usize| pad_left + (i as f32 / (n - 1).max(1) as f32) * w;
        let map_y = |v: u64| pad_top + h - ((v.saturating_sub(axis.min)) as f64 / range) as f32 * h;

        let pts: Vec<Point> = self
            .points
            .iter()
            .enumerate()
            .map(|(i, p)| Point::new(map_x(i), map_y(u64::from(p.count))))
            .collect();

        for val in axis.ticks() {
            let y = map_y(val);
            let grid_line = Path::line(Point::new(pad_left, y), Point::new(pad_left + w, y));
            frame.stroke(
                &grid_line,
                Stroke::default().with_color(grid_color).with_width(1.0),
            );

            let label = format_count_u64(val);
            frame.fill_text(canvas::Text {
                content: label,
                position: Point::new(0.0, y - 6.0),
                color: label_color,
                size: iced::Pixels(9.0),
                ..canvas::Text::default()
            });
        }

        let fill_path = Path::new(|builder| {
            builder.move_to(Point::new(pts[0].x, pad_top + h));
            builder.line_to(pts[0]);
            for &pt in &pts[1..] {
                builder.line_to(pt);
            }
            builder.line_to(Point::new(pts[n - 1].x, pad_top + h));
            builder.close();
        });
        frame.fill(&fill_path, fill_color);

        let line_path = Path::new(|builder| {
            builder.move_to(pts[0]);
            for &pt in &pts[1..] {
                builder.line_to(pt);
            }
        });
        frame.stroke(
            &line_path,
            Stroke::default().with_color(line_color).with_width(2.0),
        );

        let last = pts[n - 1];
        let dot = Path::circle(last, 5.0);
        frame.fill(&dot, dot_color);

        let label_step = ((n as f32 / 7.0).ceil() as usize).max(1);
        for (i, p) in self.points.iter().enumerate() {
            if i % label_step != 0 && i != n - 1 {
                continue;
            }
            let x = map_x(i);
            let label = short_date_label(&p.date, self.language);
            let text_x = (x - 10.0).max(0.0);
            frame.fill_text(canvas::Text {
                content: label,
                position: Point::new(text_x, pad_top + h + 8.0),
                color: label_color,
                size: iced::Pixels(9.0),
                ..canvas::Text::default()
            });
        }

        vec![frame.into_geometry()]
    }
}

fn chart_palette(is_light: bool) -> (Color, Color, Color, Color) {
    let grid_color = if is_light {
        Color::from_rgba(0.0, 0.0, 0.0, 0.08)
    } else {
        Color::from_rgba(1.0, 1.0, 1.0, 0.07)
    };
    let label_color = if is_light {
        Color::from_rgba(0.0, 0.0, 0.0, 0.45)
    } else {
        Color::from_rgba(1.0, 1.0, 1.0, 0.4)
    };
    let line_color = if is_light {
        Color::from_rgb(0.97, 0.57, 0.10) // orange
    } else {
        Color::WHITE
    };
    let fill_color = if is_light {
        Color::from_rgba(0.97, 0.57, 0.10, 0.12)
    } else {
        Color::from_rgba(1.0, 1.0, 1.0, 0.08)
    };
    (grid_color, label_color, line_color, fill_color)
}

const MAX_GRID_STEPS: u64 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CountAxis {
    min: u64,
    max: u64,
    step: u64,
    steps: u64,
}

impl CountAxis {
    fn from_counts(min: u32, max: u32) -> Self {
        let (min, max) = count_axis_bounds(min.min(max), min.max(max));
        let min = u64::from(min);
        let raw_range = u64::from(max) - min;
        let step = raw_range.div_ceil(MAX_GRID_STEPS);
        let steps = raw_range.div_ceil(step);
        let max = min + steps * step;
        Self {
            min,
            max,
            step,
            steps,
        }
    }

    fn range(self) -> u64 {
        self.max - self.min
    }

    fn ticks(self) -> impl Iterator<Item = u64> {
        (0..=self.steps).map(move |i| self.max - i * self.step)
    }
}

fn count_axis_bounds(min: u32, max: u32) -> (u32, u32) {
    if min == max {
        (min.saturating_sub(1), max.saturating_add(1))
    } else {
        (min, max)
    }
}

fn short_date_label(date: &str, language: Language) -> String {
    let Some(day) = date
        .get(..10)
        .and_then(|iso| chrono::NaiveDate::parse_from_str(iso, "%Y-%m-%d").ok())
    else {
        return date.to_owned();
    };
    let pattern = match language {
        Language::English => "%m/%d",
        Language::Spanish => "%d/%m",
    };
    day.format(pattern).to_string()
}
