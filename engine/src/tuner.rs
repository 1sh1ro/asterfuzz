//! Choosing the mix of mutations from what the run has measured.
//!
//! The mutator has two classes of edit: a *structural* one changes the
//! shape of the program -- which calls it makes, in what order -- and an
//! *argument* one changes a value inside a call.
//!
//! The mix between them was a hardcoded 0.5, on the reasoning that "an
//! argument tweak and a sequence edit get comparable numbers of attempts".
//! That is a guess about a kernel, and a guess that has to be wrong for
//! some kernels: a filesystem's answers usually turn on the shape of the
//! call sequence, while a parser's turn on the bytes.
//!
//! The run can measure it.  Every round reports how many features it
//! gained, and the tuner knows which class produced that round.  The class
//! that keeps producing coverage earns more of the next rounds; the class
//! that keeps producing nothing loses.
//!
//! The adjustment is deliberately slow.  A single round that gains nothing
//! says very little -- most rounds gain nothing at all, whichever class
//! they came from -- so the tuner reacts to a *rate* over a window, and it
//! moves the weight a little at a time.  A run that is halfway through
//! finding a new corner of the kernel should not have its mix rewritten
//! underneath it.
//!
//! The window is a number of rounds rather than a number of gains, because
//! the gains are too rare to be a clock: a run may go a thousand rounds
//! without gaining anything and still be about to.

use std::collections::VecDeque;

use crate::mutator::MutClass;

/// How the mix is adjusted.
#[derive(Clone, Debug)]
pub struct Tuner {
    /// How many rounds the current window covers.
    pub window: u64,
    /// How far the weight may move per adjustment.
    pub max_step: f64,
    /// The weight the tuner started from.
    pub start: f64,

    /// Rounds seen in the current window, per class.
    seen: [u64; 2],
    /// Rounds in the current window that gained coverage, per class.
    gained: [u64; 2],
    /// Rounds in the window whose result has not been attributed yet.
    pending: VecDeque<MutClass>,
    /// How many times the weight has been adjusted.
    pub adjustments: u64,
}

impl Default for Tuner {
    fn default() -> Self {
        Tuner {
            window: 64,
            max_step: 0.05,
            start: 0.5,
            seen: [0, 0],
            gained: [0, 0],
            pending: VecDeque::new(),
            adjustments: 0,
        }
    }
}

impl Tuner {
    /// A tuner with a window of `window` rounds and a starting weight of
    /// `start`.
    pub fn new(window: u64, start: f64) -> Self {
        Tuner {
            window: window.max(1),
            max_step: 0.05,
            start,
            ..Default::default()
        }
    }

    /// Record that a round was run from a mutation of this class.
    pub fn note_class(&mut self, class: MutClass) {
        self.pending.push_back(class);
    }

    /// Record the outcome of the round that was run from a mutation of this
    /// class: did it gain any coverage?
    pub fn note_result(&mut self, class: MutClass, gained: bool) {
        let i = match class {
            MutClass::Structural => 0,
            MutClass::Argument => 1,
        };
        self.seen[i] += 1;
        if gained {
            self.gained[i] += 1;
        }
    }

    /// Attribute the oldest pending round's outcome to the class that produced
    /// it (FIFO).
    pub fn note_round(&mut self, gained: bool) {
        if let Some(class) = self.pending.pop_front() {
            self.note_result(class, gained);
        }
        while self.pending.len() > 8 {
            // The rounds are not coming back, so the queue is not worth
            // growing without bound.
            self.pending.pop_front();
        }
    }

    /// The rounds in the current window, per class.
    pub fn seen(&self) -> (u64, u64) {
        (self.seen[0], self.seen[1])
    }

    /// The rounds in the current window that gained coverage, per class.
    pub fn gained(&self) -> (u64, u64) {
        (self.gained[0], self.gained[1])
    }

    /// The weight the tuner would set now, and the evidence behind it.
    ///
    /// Returns `None` when the window is not full yet, or when one of the
    /// two classes has too little of the window behind it to tell.
    ///
    /// The evidence is the window's contents at the moment of the move,
    /// before it is cleared: how many rounds each class had, and how many
    /// of them gained coverage.  A run that reports what drove each move
    /// can be checked; one that reports only the weight cannot.
    pub fn adjust(&mut self, weight: f64) -> Option<Adjustment> {
        let (s0, s1) = self.seen();
        if s0 + s1 < self.window {
            return None;
        }
        // A class with too few rounds behind it cannot be compared: one
        // lucky round out of one is not a rate.
        //
        // The floor has to be relative to what the current weight says the
        // class should be getting, not a fixed share of the window.  A
        // fixed quarter is self-defeating: the structural class is the
        // majority at the starting weight of 0.5, so the argument class
        // never reaches a quarter of the window and the tuner never moves
        // -- and once the weight does move, the class it moves away from
        // is the one that starves.
        // `weight` is the structural share (`seen[0]`), and `1.0 - weight` is
        // the argument share (`seen[1]`).
        let min0 = (weight * self.window as f64 * 0.25).ceil() as u64;
        let min1 = ((1.0 - weight) * self.window as f64 * 0.25).ceil() as u64;
        if s0 < min0 || s1 < min1 {
            return None;
        }
        let rate0 = self.gained[0] as f64 / s0 as f64;
        let rate1 = self.gained[1] as f64 / s1 as f64;
        if (rate0 - rate1).abs() < f64::EPSILON {
            self.seen = [0, 0];
            self.gained = [0, 0];
            return None;
        }
        let step = self.max_step.min((rate0 - rate1).abs());
        let next = if rate0 > rate1 {
            weight + step
        } else {
            weight - step
        };
        let next = next.clamp(0.05, 0.95);
        if (next - weight).abs() < f64::EPSILON {
            self.seen = [0, 0];
            self.gained = [0, 0];
            return None;
        }
        let evidence = Adjustment {
            weight: next,
            from: weight,
            rounds: [s0, s1],
            gains: [self.gained[0], self.gained[1]],
            rates: [rate0, rate1],
        };
        self.seen = [0, 0];
        self.gained = [0, 0];
        self.adjustments += 1;
        Some(evidence)
    }
}

/// What one adjustment was made on, and why.
#[derive(Clone, Copy, Debug)]
pub struct Adjustment {
    /// The weight the tuner set.
    pub weight: f64,
    /// The weight it was coming from.
    pub from: f64,
    /// The rounds each class had in the window: structural, then argument.
    pub rounds: [u64; 2],
    /// How many of those rounds gained coverage.
    pub gains: [u64; 2],
    /// The gain rate of each class over its rounds.
    pub rates: [f64; 2],
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_window_has_to_fill_before_anything_moves() {
        let mut t = Tuner::new(10, 0.5);
        for _ in 0..9 {
            t.note_round(false);
        }
        assert!(t.adjust(0.5).is_none());
    }

    #[test]
    fn a_minority_class_is_not_starved_by_its_own_share() {
        // The case that was actually broken: at the starting weight of 0.5
        // the structural class is the majority, so the argument class never
        // reaches a quarter of the window and the tuner never moves.
        //
        // The real run showed 20 structural rounds to 11 argument ones in
        // 31 rounds -- a 64/36 split, because the splice operator counts
        // as structural.  A fixed quarter of a 64-round window is 16, and
        // 11 rounds of argument cannot reach 16 inside a window of 64.
        let mut t = Tuner::new(64, 0.5);
        for _ in 0..37 {
            t.note_class(MutClass::Structural);
            t.note_round(true);
        }
        for _ in 0..27 {
            t.note_class(MutClass::Argument);
            t.note_round(false);
        }
        // The window is full and both classes have enough behind them to
        // compare, so the weight moves towards the class that is gaining.
        let next = t.adjust(0.5).expect("the window is full").weight;
        assert!(next > 0.5, "the weight should rise: {next}");
    }


    #[test]
    fn the_class_that_gains_coverage_earns_the_weight() {
        let mut t = Tuner::new(10, 0.5);
        // Five rounds from each class: the structural ones gain coverage and
        // the argument ones do not.
        for _ in 0..5 {
            t.note_class(MutClass::Structural);
            t.note_round(true);
            t.note_class(MutClass::Argument);
            t.note_round(false);
        }
        // The structural class produced every gain, so the weight moves
        // towards it.
        let next = t.adjust(0.5).expect("the window is full").weight;
        assert!(next > 0.5, "the weight should rise: {next}");
    }

    #[test]
    fn the_class_that_gains_nothing_loses_the_weight() {
        let mut t = Tuner::new(10, 0.5);
        for _ in 0..5 {
            t.note_class(MutClass::Structural);
            t.note_round(false);
            t.note_class(MutClass::Argument);
            t.note_round(true);
        }
        let next = t.adjust(0.5).expect("the window is full").weight;
        assert!(next < 0.5, "the weight should fall: {next}");
    }

    #[test]
    fn a_class_with_too_little_of_the_window_is_not_compared() {
        let mut t = Tuner::new(10, 0.5);
        // Nine structural rounds and one argument round: the argument class
        // has a single round behind it, which is not a rate.
        for _ in 0..9 {
            t.note_class(MutClass::Structural);
            t.note_round(true);
        }
        t.note_class(MutClass::Argument);
        t.note_round(false);
        assert!(t.adjust(0.5).is_none());
    }

    #[test]
    fn the_weight_stays_inside_the_range_a_probability_can_take() {
        let mut t = Tuner::new(4, 0.5);
        for _ in 0..40 {
            t.note_class(MutClass::Structural);
            t.note_round(true);
            if let Some(a) = t.adjust(0.95) {
                assert!(a.weight <= 0.95 && a.weight >= 0.05, "{}", a.weight);
            }
        }
    }

    #[test]
    fn an_adjustment_carries_the_evidence_it_was_made_on() {
        // A run that reports only the weight cannot be checked.  The
        // evidence says what the window held at the moment of the move.
        let mut t = Tuner::new(64, 0.5);
        for _ in 0..37 {
            t.note_class(MutClass::Structural);
            t.note_round(true);
        }
        for _ in 0..27 {
            t.note_class(MutClass::Argument);
            t.note_round(false);
        }
        let a = t.adjust(0.5).expect("the window is full");
        assert_eq!(a.from, 0.5);
        assert_eq!(a.rounds, [37, 27]);
        assert_eq!(a.gains, [37, 0]);
        assert!(a.rates[0] > a.rates[1]);
        assert!(a.weight > 0.5, "the gaining class earns the weight");
        // And the window is cleared, so the next adjustment starts fresh.
        assert_eq!(t.seen(), (0, 0));
    }

    #[test]
    fn a_window_is_cleared_after_an_adjustment() {
        let mut t = Tuner::new(4, 0.5);
        for _ in 0..2 {
            t.note_class(MutClass::Structural);
            t.note_round(true);
            t.note_class(MutClass::Argument);
            t.note_round(false);
        }
        assert!(t.adjust(0.5).is_some());
        // The window is empty again, so the next adjustment waits.
        assert!(t.adjust(0.6).is_none());
    }

    #[test]
    fn floors_follow_each_classs_own_share_away_from_half() {
        // At weight = 0.85, structural gets ~85% of the rounds and argument
        // gets ~15%. Argument's floor is ceil(0.15 * 64 * 0.25) = 3, not
        // ceil(0.85 * 64 * 0.25) = 14 (which it could never reach).
        let mut t = Tuner::new(64, 0.5);
        for _ in 0..54 {
            t.note_result(MutClass::Structural, false);
        }
        for _ in 0..10 {
            t.note_result(MutClass::Argument, true);
        }
        let a = t
            .adjust(0.85)
            .expect("argument met its own share floor at weight=0.85");
        assert!(a.weight < 0.85, "argument out-gained structural: {}", a.weight);
    }

    #[test]
    fn a_tied_window_resets_instead_of_growing_forever() {
        let mut t = Tuner::new(8, 0.5);
        for _ in 0..4 {
            t.note_result(MutClass::Structural, false);
            t.note_result(MutClass::Argument, false);
        }
        assert!(t.adjust(0.5).is_none());
        assert_eq!(t.seen(), (0, 0));
        assert_eq!(t.gained(), (0, 0));
    }

    #[test]
    fn pending_queue_attributes_rounds_fifo() {
        let mut t = Tuner::new(4, 0.5);
        t.note_class(MutClass::Structural);
        t.note_class(MutClass::Argument);
        t.note_round(true);
        t.note_round(false);
        assert_eq!(t.seen(), (1, 1));
        assert_eq!(t.gained(), (1, 0));
    }
}
