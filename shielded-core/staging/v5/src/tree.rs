//! Sparse depth-32 note tree. Reference/fixture code for tests and vectors; the ledger and
//! wallets have their own tree code.
use std::collections::HashMap;

use crate::field::Digest;
use crate::hash::{DEPTH, empty_subtrees, node};

#[derive(Clone, Default)]
pub struct SparseTree {
    nodes: HashMap<(usize, u64), Digest>,
}

impl SparseTree {
    pub fn new() -> Self {
        Self::default()
    }

    fn get(&self, level: usize, index: u64) -> Digest {
        self.nodes.get(&(level, index)).copied().unwrap_or(empty_subtrees()[level])
    }

    pub fn set(&mut self, index: u32, leaf: Digest) {
        let mut idx = index as u64;
        self.nodes.insert((0, idx), leaf);
        for level in 0..DEPTH {
            let l = self.get(level, idx & !1);
            let r = self.get(level, idx | 1);
            idx >>= 1;
            self.nodes.insert((level + 1, idx), node(&l, &r));
        }
    }

    pub fn root(&self) -> Digest {
        self.get(DEPTH, 0)
    }

    pub fn path(&self, index: u32) -> [Digest; DEPTH] {
        let mut idx = index as u64;
        core::array::from_fn(|level| {
            let s = self.get(level, idx ^ 1);
            idx >>= 1;
            s
        })
    }
}
