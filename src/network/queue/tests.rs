extern crate std;

use super::*;
use std::{vec, vec::Vec};

#[test]
fn wrapped_middle_removal_and_refill_keep_logical_fifo() {
    let mut queue = Queue::<u8, 4>::new();
    for n in 0..4 {
        assert!(queue.push(n).is_ok());
    }
    assert_eq!(queue.pop(), Some(0));
    assert_eq!(queue.pop(), Some(1));
    assert!(queue.push(4).is_ok());
    assert!(queue.push(5).is_ok());
    assert_eq!(queue.get(2), Some(&4));
    assert_eq!(queue.remove(1), Some(3));
    assert_eq!(queue.len(), 3);
    assert!(queue.push(6).is_ok());
    *queue.get_mut(1).unwrap() = 40;
    let actual: Vec<_> = (0..4).map(|_| queue.pop().unwrap()).collect();
    assert_eq!(
        actual,
        vec![2, 40, 5, 6],
        "selection preserves wrapped logical FIFO"
    );
    assert_eq!(queue.get(0), None);
}

#[test]
fn every_wrap_length_and_removal_matches_fifo_model() {
    for wrap in 0..4 {
        for length in 0..=4 {
            for removed in 0..=4 {
                let mut queue = Queue::<usize, 4>::new();
                for _ in 0..wrap {
                    assert!(queue.push(99).is_ok());
                    assert_eq!(queue.pop(), Some(99));
                }
                for n in 0..length {
                    assert!(queue.push(n).is_ok());
                }
                let mut expected: Vec<_> = (0..length).collect();
                let value = if removed < length {
                    Some(expected.remove(removed))
                } else {
                    None
                };
                assert_eq!(queue.remove(removed), value);
                assert_eq!(queue.len(), expected.len());
                for (index, entry) in expected.iter().enumerate() {
                    assert_eq!(queue.get(index), Some(entry));
                }
                assert_eq!(queue.get(expected.len()), None);
                for entry in expected {
                    assert_eq!(queue.pop(), Some(entry));
                }
                assert_eq!(queue.pop(), None);
            }
        }
    }
}

#[test]
fn zero_capacity_and_out_of_range_reads_never_index_the_ring() {
    let mut queue = Queue::<u8, 0>::new();
    assert!(queue.push(1).is_err());
    assert_eq!(queue.front(), None);
    assert_eq!(queue.get_mut(0), None);
    assert_eq!(queue.get(usize::MAX), None);
    assert_eq!(queue.get_mut(usize::MAX), None);
    assert_eq!(queue.remove(usize::MAX), None);
    queue.clear();
    assert_eq!(queue.len(), 0);
}
