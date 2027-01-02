use kf_proof::recording_replay::assert_group_matches_recordings;

#[test]
fn r4_g2_all_actions_match_recordings() {
    let summary = assert_group_matches_recordings("g2");
    if std::env::var("KF_REPLAY_FILTER").ok().filter(|s| !s.is_empty()).is_none() {
        assert_eq!(summary.steps, 85, "G2 must have all 85 actions");
        assert_eq!(summary.cases, 1192, "G2 must replay all 1192 recorded cases");
    }
}
