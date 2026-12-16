use super::*;
use crate::app::view::shared::landing::capture;

fn inspect<M: 'static>(content: Element<'_, M>) -> capture::Inspection {
    capture::inspect_rendered_full_window(
        "download-stats-behavior",
        content,
        (1024, 900),
        "dark",
        theme::Theme::dark(),
    )
}

#[test]
fn unknown_and_loading_totals_are_distinct_from_measured_zero() {
    let missing: Element<'_, ()> = downloads_card(None, None, false);
    let view = inspect(missing);
    assert!(view.contains("—"));
    assert!(!view.contains("0.00%"));
    let loading: Element<'_, ()> = downloads_card(None, None, true);
    assert!(inspect(loading).contains("Loading…"));
    let stats = DownloadStats {
        total: 0,
        breakdown: Default::default(),
        last_updated: String::new(),
    };
    let measured: Element<'_, ()> = downloads_card(Some(&stats), Some(0), false);
    let view = inspect(measured);
    assert!(view.contains("TOTAL INSTALLER DOWNLOADS"));
    assert!(view.contains("of 1 000 000 installer downloads"));
    assert!(view.contains("0.00% of goal"));
    assert!(view.contains("+0 installer downloads today"));
}

#[test]
fn download_goal_keeps_actual_total_even_above_one_hundred_percent() {
    for (total, formatted, percentage) in [
        (12345, "12 345", "1.23%"),
        (1000000, "1 000 000", "100.00%"),
        (1500000, "1 500 000", "150.00%"),
    ] {
        let stats = DownloadStats {
            total,
            breakdown: Default::default(),
            last_updated: String::new(),
        };
        let content: Element<'_, ()> = downloads_card(Some(&stats), Some(42), false);
        let view = inspect(content);
        assert!(view.contains(formatted));
        assert!(view.contains(percentage));
        assert!(view.contains("+42 installer downloads today"));
    }
}

#[test]
fn period_selector_emits_each_requested_period_without_running_a_fetch() {
    for selected in [
        StatsPeriod::Day,
        StatsPeriod::Week,
        StatsPeriod::Month,
        StatsPeriod::Year,
    ] {
        let render = || chart_card(None, StatsPeriod::Day, false, |period| period);
        let messages = capture::click_text(render(), selected.label(), 0, (1024, 900));
        assert_eq!(messages, [selected]);
    }
    assert!(
        inspect(chart_card(Some(&[]), StatsPeriod::Day, false, |period| {
            period
        }))
        .contains("No data")
    );
    assert!(
        inspect(chart_card(None, StatsPeriod::Day, true, |period| period)).contains("Loading…")
    );
}

#[test]
fn charts_accept_single_zero_and_sparse_series_without_inventing_empty_state() {
    for values in [vec![0], vec![10], vec![0, 5, 0], vec![u32::MAX, 1, 100]] {
        let points = values
            .into_iter()
            .enumerate()
            .map(|(i, count)| TimeseriesPoint {
                date: format!("2026-11-{:02}", i + 1),
                count,
            })
            .collect::<Vec<_>>();
        let view = inspect(chart_card(
            Some(&points),
            StatsPeriod::Month,
            false,
            |period| period,
        ));
        assert!(!view.contains("No data"));
        assert!(!view.contains("Loading…"));
        assert!(view.contains("Month"));
    }
}

#[test]
fn flat_counts_use_an_axis_that_contains_the_actual_count() {
    assert_eq!(count_axis_bounds(412, 412), (411, 413));
    assert_eq!(count_axis_bounds(0, 0), (0, 1));
    assert_eq!(
        count_axis_bounds(u32::MAX, u32::MAX),
        (u32::MAX - 1, u32::MAX)
    );
    assert_eq!(count_axis_bounds(10, 20), (10, 20));
}

#[test]
fn count_axis_ticks_are_evenly_spaced_for_all_ranges() {
    let cases: &[(u32, u32, &[u64])] = &[
        (0, 0, &[1, 0]),
        (412, 412, &[413, 412, 411]),
        (
            u32::MAX,
            u32::MAX,
            &[u64::from(u32::MAX), u64::from(u32::MAX - 1)],
        ),
        (0, 4, &[4, 3, 2, 1, 0]),
        (0, 5, &[6, 4, 2, 0]),
        (10, 15, &[16, 14, 12, 10]),
        (0, 6, &[6, 4, 2, 0]),
        (10, 16, &[16, 14, 12, 10]),
        (0, 7, &[8, 6, 4, 2, 0]),
        (0, 8, &[8, 6, 4, 2, 0]),
        (0, 9, &[9, 6, 3, 0]),
        (10, 20, &[22, 19, 16, 13, 10]),
        (0, 100, &[100, 75, 50, 25, 0]),
        (0, 101, &[104, 78, 52, 26, 0]),
        (
            0,
            u32::MAX,
            &[
                4_294_967_296,
                3_221_225_472,
                2_147_483_648,
                1_073_741_824,
                0,
            ],
        ),
    ];

    for &(min, max, expected) in cases {
        let axis = CountAxis::from_counts(min, max);
        let ticks: Vec<u64> = axis.ticks().collect();
        assert_eq!(ticks, expected, "unexpected ticks for ({min}, {max})");
    }
    assert_eq!(format_count_u64(4_294_967_296), "4 294 967 296");

    for min in [0_u32, 10, 412] {
        for span in 0_u32..=250 {
            let max = min + span;
            let axis = CountAxis::from_counts(min, max);
            let ticks: Vec<u64> = axis.ticks().collect();
            assert!(axis.min <= u64::from(min));
            assert!(u64::from(max) <= axis.max);
            assert!((1..=MAX_GRID_STEPS).contains(&axis.steps));
            assert_eq!(ticks.first().copied(), Some(axis.max));
            assert_eq!(ticks.last().copied(), Some(axis.min));
            assert!(axis.step > 0);
            for window in ticks.windows(2) {
                assert_eq!(
                    window[0] - window[1],
                    axis.step,
                    "uneven tick spacing for ({min}, {max}): {ticks:?}"
                );
            }
            if min < max {
                assert!(axis.max - u64::from(max) <= 3);
            }
        }
    }
}

#[test]
fn chart_dates_and_period_controls_follow_the_display_language() {
    assert_eq!(
        short_date_label("2026-12-16T00:00:00Z", Language::English),
        "12/16"
    );
    assert_eq!(short_date_label("2026-12-16", Language::Spanish), "16/12");
    let view = coincube_ui::locale::render_in(Language::Spanish, || {
        inspect(chart_card(None, StatsPeriod::Year, false, |period| period))
    });
    for label in ["Día", "Semana", "Mes", "Año"] {
        assert!(view.contains(label));
    }
}
