//! Integration tests against the rule engine + storage boundary.

use std::sync::Arc;

use wpf::{
    rules::{enforcer::NullEnforcer, Rule, RuleEngine, RuleScope, RuleTarget},
    store::Store,
};

fn tmp_store() -> (tempfile::TempDir, Store) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("wpf.db")).unwrap();
    (dir, store)
}

#[test]
fn add_and_remove_persistent_rule_round_trip() {
    let (_dir, store) = tmp_store();
    let enforcer = Arc::new(NullEnforcer::new());
    let engine = RuleEngine::new(store.clone(), enforcer.clone()).unwrap();

    let r = Rule::new_block(
        RuleScope::Persistent,
        RuleTarget::Ip("1.2.3.4".parse().unwrap()),
        Some("test".into()),
    );
    let id = engine.add(r.clone()).unwrap();
    assert_eq!(engine.snapshot().len(), 1);
    assert!(engine
        .index_snapshot()
        .ip
        .contains_key(&"1.2.3.4".parse().unwrap()));

    // Reload engine — persistent rule should survive.
    let engine2 = RuleEngine::new(store.clone(), enforcer.clone()).unwrap();
    assert_eq!(engine2.snapshot().len(), 1);

    engine2.remove(id).unwrap();
    assert!(engine2.snapshot().is_empty());
    let engine3 = RuleEngine::new(store, enforcer).unwrap();
    assert!(engine3.snapshot().is_empty());
}

#[test]
fn session_rule_does_not_persist() {
    let (_dir, store) = tmp_store();
    let enforcer = Arc::new(NullEnforcer::new());
    let engine = RuleEngine::new(store.clone(), enforcer.clone()).unwrap();
    let r = Rule::new_block(
        RuleScope::Session,
        RuleTarget::ProcName("zoom".into()),
        None,
    );
    engine.add(r).unwrap();
    assert_eq!(engine.snapshot().len(), 1);
    drop(engine);
    let engine2 = RuleEngine::new(store, enforcer).unwrap();
    assert!(engine2.snapshot().is_empty());
}

#[test]
fn duplicate_rule_rejected() {
    let (_dir, store) = tmp_store();
    let enforcer = Arc::new(NullEnforcer::new());
    let engine = RuleEngine::new(store, enforcer).unwrap();
    let r = Rule::new_block(RuleScope::Session, RuleTarget::Pid(42), None);
    engine.add(r.clone()).unwrap();
    assert!(engine.add(r).is_err());
}
