//! Reverse-DNS enrichment with a tiny LRU cache.
//!
//! This is *best effort*: the kernel only sees IPs, so we look up PTR
//! records opportunistically. The cache keeps resolver traffic low and
//! avoids blocking the event pipeline — all lookups run on a dedicated
//! tokio task via a bounded queue.

use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use hickory_resolver::{config::*, TokioAsyncResolver};
use tokio::sync::mpsc;

const TTL: Duration = Duration::from_secs(600);
const CACHE_CAP: usize = 2048;

#[derive(Clone)]
pub struct DnsCache {
    inner: Arc<Mutex<HashMap<IpAddr, (String, Instant)>>>,
    tx: mpsc::Sender<IpAddr>,
}

impl DnsCache {
    pub fn spawn() -> Self {
        let (tx, mut rx) = mpsc::channel::<IpAddr>(512);
        let inner = Arc::new(Mutex::new(HashMap::new()));
        let inner_c = inner.clone();
        tokio::spawn(async move {
            let resolver = TokioAsyncResolver::tokio(
                ResolverConfig::default(),
                ResolverOpts::default(),
            );
            while let Some(ip) = rx.recv().await {
                let Ok(names) = resolver.reverse_lookup(ip).await else { continue };
                let name = names
                    .iter()
                    .next()
                    .map(|n: &hickory_resolver::proto::rr::rdata::PTR| {
                        n.to_string().trim_end_matches('.').to_string()
                    });
                if let Some(name) = name {
                    let mut map = inner_c.lock().unwrap();
                    if map.len() >= CACHE_CAP {
                        // Drop oldest — cheap eviction for an LRU-ish store.
                        if let Some(k) = map
                            .iter()
                            .min_by_key(|(_, (_, t))| *t)
                            .map(|(k, _)| *k)
                        {
                            map.remove(&k);
                        }
                    }
                    map.insert(ip, (name, Instant::now()));
                }
            }
        });
        Self { inner, tx }
    }

    pub fn lookup(&self, ip: IpAddr) -> Option<String> {
        let map = self.inner.lock().unwrap();
        match map.get(&ip) {
            Some((name, at)) if at.elapsed() < TTL => Some(name.clone()),
            _ => {
                let _ = self.tx.try_send(ip);
                None
            }
        }
    }
}
