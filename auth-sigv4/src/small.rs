// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A short per-request list kept on the stack: up to `N` entries inline, a heap `Vec` past them.
//! The signer's lists (the signed lines, the fields it sets) have a size known before the first
//! push, so the common request allocates nothing for them; the order is kept on both paths.

/// Up to `N` entries inline, else a `Vec`; insertion order kept.
pub(crate) enum Small<T, const N: usize> {
    /// The first `len` of `items` are the list; the rest are `T::default()` placeholders.
    Inline { items: [T; N], len: usize },
    /// Past `N`.
    Heap(Vec<T>),
}

impl<T: Default, const N: usize> Small<T, N> {
    /// An empty list for at least `capacity` entries: inline when they fit.
    pub(crate) fn with_capacity(capacity: usize) -> Self {
        if capacity <= N {
            Self::Inline {
                items: std::array::from_fn(|_| T::default()),
                len: 0,
            }
        } else {
            Self::Heap(Vec::with_capacity(capacity))
        }
    }

    /// Append `value` (spilling to the heap, in order, past `N`).
    pub(crate) fn push(&mut self, value: T) {
        match self {
            Self::Inline { items, len } if *len < N => {
                items[*len] = value;
                *len += 1;
            }
            Self::Inline { items, len } => {
                let mut spilled = Vec::with_capacity(N * 2);
                spilled.extend(items[..*len].iter_mut().map(std::mem::take));
                spilled.push(value);
                *self = Self::Heap(spilled);
            }
            Self::Heap(v) => v.push(value),
        }
    }

    /// Insert `value` at `at` (at most the length), the entries from `at` on moved up one: the order
    /// is kept, and the list spills to the heap past `N` as [`Self::push`] spills it.
    pub(crate) fn insert(&mut self, at: usize, value: T) {
        self.push(value);
        self.as_mut_slice()[at..].rotate_right(1);
    }
}

impl<T, const N: usize> Small<T, N> {
    /// Whether there are none.
    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.as_slice().is_empty()
    }

    /// The entries, in order.
    pub(crate) fn as_slice(&self) -> &[T] {
        match self {
            Self::Inline { items, len } => &items[..*len],
            Self::Heap(v) => v,
        }
    }

    /// The entries, in order, mutably.
    pub(crate) fn as_mut_slice(&mut self) -> &mut [T] {
        match self {
            Self::Inline { items, len } => &mut items[..*len],
            Self::Heap(v) => v,
        }
    }
}

impl<T, const N: usize> IntoIterator for Small<T, N> {
    type Item = T;
    type IntoIter = IntoIter<T, N>;

    fn into_iter(self) -> IntoIter<T, N> {
        match self {
            Self::Inline { items, len } => IntoIter::Inline(items.into_iter().take(len)),
            Self::Heap(v) => IntoIter::Heap(v.into_iter()),
        }
    }
}

/// [`Small`]'s entries by value, in order.
pub(crate) enum IntoIter<T, const N: usize> {
    Inline(std::iter::Take<std::array::IntoIter<T, N>>),
    Heap(std::vec::IntoIter<T>),
}

impl<T, const N: usize> Iterator for IntoIter<T, N> {
    type Item = T;

    fn next(&mut self) -> Option<T> {
        match self {
            Self::Inline(i) => i.next(),
            Self::Heap(i) => i.next(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Small;

    /// Order is kept inline, across the spill and on the heap, and nothing is lost or invented.
    #[test]
    fn keeps_order_inline_across_the_spill_and_on_the_heap() {
        for capacity in [0, 2, 3, 4, 9] {
            for count in 0..10 {
                let mut list: Small<String, 3> = Small::with_capacity(capacity);
                for i in 0..count {
                    list.push(i.to_string());
                }
                let expected: Vec<String> = (0..count).map(|i| i.to_string()).collect();
                assert_eq!(list.as_slice(), expected.as_slice(), "{capacity} {count}");
                list.as_mut_slice().reverse();
                let mut back: Vec<String> = list.into_iter().collect();
                back.reverse();
                assert_eq!(back, expected, "{capacity} {count}");
            }
        }
    }

    /// A list that fits is inline; one that does not is on the heap from the start.
    #[test]
    fn sized_up_front_it_never_spills() {
        assert!(matches!(
            Small::<u8, 4>::with_capacity(4),
            Small::Inline { .. }
        ));
        assert!(matches!(Small::<u8, 4>::with_capacity(5), Small::Heap(_)));
    }
}
