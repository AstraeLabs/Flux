//! Per-fragment content-key resolution for a KID that was given several `--key` values

use std::path::Path;

use super::key_sanity::{self, CheckSource};
use super::{CliError, CliResult};
use crate::cenc::SampleEncryptionEntry;
use crate::cenc_decrypt::{DecryptScratch, KeyMap, TrackCrypto};

/// The still-encrypted sample(s) one fragment is checked on.
pub(crate) struct Probe {
    entries: Vec<SampleEncryptionEntry>,
    ciphertexts: Vec<Vec<u8>>,
    durations: Vec<u32>,
    last_is_frag_end: bool,
    keyframe: bool,
}

impl Probe {
    /// Pick the probe samples of one fragment and read their bytes with `read(i)`.
    /// `entries[i]`, `is_sync(i)` and `duration(i)` describe the fragment's samples.
    /// `None` when nothing in the fragment is encrypted.
    pub(crate) fn build(
        cfg: &crate::CodecConfig,
        entries: &[SampleEncryptionEntry],
        is_sync: impl Fn(usize) -> bool,
        duration: impl Fn(usize) -> u32,
        mut read: impl FnMut(usize) -> CliResult<Vec<u8>>,
    ) -> CliResult<Option<Probe>> {
        let Some((indices, last_is_frag_end)) =
            key_sanity::probe_indices_by(entries, &is_sync, key_sanity::wanted_samples(cfg))
        else {
            return Ok(None);
        };
        let mut probe = Probe {
            entries: Vec::with_capacity(indices.len()),
            ciphertexts: Vec::with_capacity(indices.len()),
            durations: Vec::with_capacity(indices.len()),
            last_is_frag_end,
            keyframe: is_sync(indices[0]),
        };
        for &i in &indices {
            probe.entries.push(entries[i].clone());
            probe.ciphertexts.push(read(i)?);
            probe.durations.push(duration(i));
        }
        Ok(Some(probe))
    }
}

/// Why a fragment's key could not be proven on the fragment itself.
#[derive(Clone, Copy)]
enum Why {
    NoKeyframe,
    NoChecker,
    SeveralPass,
}

impl Why {
    fn text(self) -> &'static str {
        match self {
            Why::NoKeyframe => "no keyframe to check",
            Why::NoChecker => "no native check for this codec/profile and no usable ffmpeg verdict",
            Why::SeveralPass => "ffmpeg accepts more than one of the keys",
        }
    }
}

enum Frag {
    /// Nothing encrypted: any key will do.
    Free,
    /// This candidate decrypts the fragment's probe sample cleanly.
    Proven(usize),
    /// Not provable on its own; `allowed[k]` is false for candidates the checks rejected.
    Unproven { allowed: Vec<bool>, why: Why },
}

/// Collects one track's fragments in order and decides which candidate key each one uses.
pub(crate) struct KeyPlanner<'a> {
    track_id: u32,
    kid: [u8; 16],
    crypto_track: &'a TrackCrypto,
    cfg: &'a crate::CodecConfig,
    candidates: Vec<&'a [u8; 16]>,
    ffmpeg: Option<&'a Path>,
    labels: Vec<usize>,
    frags: Vec<Frag>,
    last_proven: Option<usize>,
    scratch: DecryptScratch,
    trial: Vec<Vec<u8>>,
}

/// The key each fragment of a track uses, by the caller's fragment label.
pub(crate) struct KeyPlan {
    kid: [u8; 16],
    labels: Vec<usize>,
    choice: Vec<usize>,
}

impl KeyPlan {
    /// The key for the fragment pushed with `label`.
    pub(crate) fn key<'k>(&self, key_map: &'k KeyMap, label: usize) -> Option<&'k [u8; 16]> {
        let pos = self.labels.binary_search(&label).ok()?;
        key_map.get_all(&self.kid).nth(self.choice[pos])
    }
}

fn is_video(cfg: &crate::CodecConfig) -> bool {
    matches!(
        cfg,
        crate::CodecConfig::Avc { .. }
            | crate::CodecConfig::Hevc { .. }
            | crate::CodecConfig::Vvc { .. }
            | crate::CodecConfig::Av1 { .. }
            | crate::CodecConfig::Vp9 { .. }
            | crate::CodecConfig::Vp8 { .. }
            | crate::CodecConfig::Mpeg2Video { .. }
    )
}

fn ambiguous(track_id: u32, detail: String) -> CliError {
    CliError::KeySelectionFailed { track_id, detail }
}

impl<'a> KeyPlanner<'a> {
    /// A planner for `crypto_track` when it is protected and its KID has several keys;
    /// `None` when a single key (or none) applies and no per-fragment choice is needed.
    pub(crate) fn for_track(
        key_map: &'a KeyMap,
        crypto_track: &'a TrackCrypto,
        cfg: &'a crate::CodecConfig,
        ffmpeg: Option<&'a Path>,
    ) -> Option<Self> {
        let kid = crypto_track.tenc.default_kid;
        if crypto_track.tenc.default_is_protected == 0 {
            return None;
        }
        let candidates = key_map.get_all_for_track(crypto_track.track_id, &kid);
        if candidates.len() <= 1 {
            return None;
        }
        Some(Self {
            track_id: crypto_track.track_id,
            kid,
            crypto_track,
            cfg,
            candidates,
            ffmpeg,
            labels: Vec::new(),
            frags: Vec::new(),
            last_proven: None,
            scratch: DecryptScratch::default(),
            trial: Vec::new(),
        })
    }

    /// Add the next fragment (labels must increase). Fails at once when no key decrypts it.
    pub(crate) fn push(&mut self, label: usize, probe: Option<Probe>) -> CliResult<()> {
        debug_assert!(self.labels.last().is_none_or(|&l| l < label));
        let frag = match probe {
            None => Frag::Free,
            Some(p) => self.judge(label, &p)?,
        };
        if let Frag::Proven(k) = frag {
            self.last_proven = Some(k);
        }
        self.labels.push(label);
        self.frags.push(frag);
        Ok(())
    }

    fn judge(&mut self, label: usize, p: &Probe) -> CliResult<Frag> {
        let n = self.candidates.len();
        if is_video(self.cfg) && !p.keyframe {
            return Ok(Frag::Unproven {
                allowed: vec![true; n],
                why: Why::NoKeyframe,
            });
        }
        // The key that worked last goes first: in steady state one check per fragment.
        let start = self.last_proven.unwrap_or(0);
        let order = std::iter::once(start).chain((0..n).filter(|&i| i != start));
        let mut allowed = vec![true; n];
        let mut ffmpeg_pass: Vec<usize> = Vec::new();
        let mut first_err: Option<String> = None;
        self.trial.resize_with(p.ciphertexts.len(), Vec::new);
        for k in order {
            for ((buf, ct), entry) in self.trial.iter_mut().zip(&p.ciphertexts).zip(&p.entries) {
                buf.clear();
                buf.extend_from_slice(ct);
                crate::cenc_decrypt::decrypt_sample_slice(
                    self.crypto_track.scheme,
                    &self.crypto_track.tenc,
                    entry,
                    self.candidates[k],
                    buf,
                    &mut self.scratch,
                )?;
            }
            let samples: Vec<&[u8]> = self.trial.iter().map(Vec::as_slice).collect();
            match key_sanity::check_samples_sourced(
                self.cfg,
                &samples,
                &p.durations,
                p.last_is_frag_end,
                self.ffmpeg,
            ) {
                Ok(Some(CheckSource::Native)) => return Ok(Frag::Proven(k)),
                Ok(Some(CheckSource::Ffmpeg)) => ffmpeg_pass.push(k),
                Ok(None) => {}
                Err(e) => {
                    allowed[k] = false;
                    first_err.get_or_insert(e);
                }
            }
        }
        if let [k] = ffmpeg_pass[..] {
            return Ok(Frag::Proven(k));
        }
        if !allowed.contains(&true) {
            return Err(CliError::KeySanityCheckFailed {
                track_id: self.track_id,
                detail: format!(
                    "fragment #{label}: none of the {n} keys given for this KID decrypts it ({})",
                    first_err.unwrap_or_default()
                ),
            });
        }
        let why = if ffmpeg_pass.len() > 1 {
            Why::SeveralPass
        } else {
            Why::NoChecker
        };
        Ok(Frag::Unproven { allowed, why })
    }

    /// Decide every fragment's key. Fragments that could not be checked take the key of the
    /// checked fragments around them; a key change across such fragments is refused.
    pub(crate) fn finish(self) -> CliResult<KeyPlan> {
        let choice = Resolver {
            track_id: self.track_id,
            n: self.candidates.len(),
            labels: &self.labels,
            frags: &self.frags,
        }
        .resolve()?;
        Ok(KeyPlan {
            kid: self.kid,
            labels: self.labels,
            choice,
        })
    }
}

/// The pure part of [`KeyPlanner::finish`]: from per-fragment verdicts to one key per fragment.
struct Resolver<'f> {
    track_id: u32,
    n: usize,
    labels: &'f [usize],
    frags: &'f [Frag],
}

impl Resolver<'_> {
    fn resolve(&self) -> CliResult<Vec<usize>> {
        let n = self.n;
        let mut choice = vec![0usize; self.frags.len()];
        let proven: Vec<(usize, usize)> = self
            .frags
            .iter()
            .enumerate()
            .filter_map(|(i, f)| match f {
                Frag::Proven(k) => Some((i, *k)),
                _ => None,
            })
            .collect();

        if proven.is_empty() {
            // Nothing provable: only a key that every fragment accepts and that is the sole
            // survivor (all the other keys were rejected somewhere) can be taken.
            let mut common = vec![true; n];
            let mut why = None;
            for f in self.frags {
                if let Frag::Unproven { allowed, why: w } = f {
                    why.get_or_insert(*w);
                    for (c, a) in common.iter_mut().zip(allowed) {
                        *c &= *a;
                    }
                }
            }
            let Some(why) = why else {
                return Ok(choice); // nothing encrypted at all
            };
            let survivors: Vec<usize> = (0..n).filter(|&k| common[k]).collect();
            return match survivors[..] {
                [k] => {
                    choice.fill(k);
                    Ok(choice)
                }
                _ => Err(ambiguous(
                    self.track_id,
                    format!(
                        "{n} keys were given for this KID but no fragment could be checked ({}),                          so they cannot be told apart; pass only the right key",
                        why.text()
                    ),
                )),
            };
        }

        let mut lo = 0usize;
        let mut left: Option<(usize, usize)> = None;
        for &(i, k) in &proven {
            self.fill_gap(lo, i, left, Some((i, k)), &mut choice)?;
            choice[i] = k;
            left = Some((i, k));
            lo = i + 1;
        }
        self.fill_gap(lo, self.frags.len(), left, None, &mut choice)?;
        Ok(choice)
    }

    fn accepts(&self, j: usize, k: usize) -> bool {
        match &self.frags[j] {
            Frag::Unproven { allowed, .. } => allowed[k],
            _ => true,
        }
    }

    fn first_why(&self, lo: usize, hi: usize) -> &'static str {
        self.frags[lo..hi]
            .iter()
            .find_map(|f| match f {
                Frag::Unproven { why, .. } => Some(why.text()),
                _ => None,
            })
            .unwrap_or("")
    }

    /// Assign keys to the unproven fragments `lo..hi`, bounded by the proven fragments `left`
    /// and `right` (`(index, key)`; at least one of them exists).
    fn fill_gap(
        &self,
        lo: usize,
        hi: usize,
        left: Option<(usize, usize)>,
        right: Option<(usize, usize)>,
        choice: &mut [usize],
    ) -> CliResult<()> {
        if lo >= hi {
            return Ok(());
        }
        let label = |j: usize| self.labels[j];
        let any_unproven = (lo..hi).any(|j| matches!(self.frags[j], Frag::Unproven { .. }));
        if let (Some((li, l)), Some((ri, r))) = (left, right)
            && l != r
            && any_unproven
        {
            // The key switches at some fragment `s` in lo..=hi: before it `l`, from it on `r`.
            // pre[s]: every fragment in lo..s accepts l; suf[s]: every fragment in s..hi accepts r.
            let len = hi - lo;
            let mut pre = vec![true; len + 1];
            for s in 1..=len {
                pre[s] = pre[s - 1] && self.accepts(lo + s - 1, l);
            }
            let mut suf = vec![true; len + 1];
            for s in (0..len).rev() {
                suf[s] = suf[s + 1] && self.accepts(lo + s, r);
            }
            let switch: Vec<usize> = (0..=len).filter(|&s| pre[s] && suf[s]).collect();
            return match switch[..] {
                [s] => {
                    choice[lo..lo + s].fill(l);
                    choice[lo + s..hi].fill(r);
                    Ok(())
                }
                [] => Err(ambiguous(
                    self.track_id,
                    format!(
                        "fragments #{}..=#{} accept neither key #{} (used by fragment #{}) nor \
                         key #{} (used by fragment #{}) consistently",
                        label(lo),
                        label(hi - 1),
                        l + 1,
                        label(li),
                        r + 1,
                        label(ri)
                    ),
                )),
                _ => Err(ambiguous(
                    self.track_id,
                    format!(
                        "fragment #{} uses key #{} and fragment #{} uses key #{}, but fragments \
                         #{}..=#{} in between cannot be checked on their own ({}), so the \
                         fragment where the key changes is unknown; refusing to guess",
                        label(li),
                        l + 1,
                        label(ri),
                        r + 1,
                        label(lo),
                        label(hi - 1),
                        self.first_why(lo, hi)
                    ),
                )),
            };
        }
        let (_, k) = left
            .or(right)
            .expect("fill_gap is called next to at least one proven fragment");
        if let Some(j) = (lo..hi).find(|&j| !self.accepts(j, k)) {
            return Err(ambiguous(
                self.track_id,
                format!(
                    "fragment #{} rejects key #{}, the key of the nearest checked fragment, and \
                     cannot be checked on its own ({})",
                    label(j),
                    k + 1,
                    self.first_why(j, j + 1)
                ),
            ));
        }
        choice[lo..hi].fill(k);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(frags: Vec<Frag>, n: usize) -> Result<Vec<usize>, String> {
        let labels: Vec<usize> = (0..frags.len()).collect();
        Resolver {
            track_id: 1,
            n,
            labels: &labels,
            frags: &frags,
        }
        .resolve()
        .map_err(|e| e.to_string())
    }

    fn p(k: usize) -> Frag {
        Frag::Proven(k)
    }

    fn u() -> Frag {
        Frag::Unproven {
            allowed: vec![true, true],
            why: Why::NoKeyframe,
        }
    }

    fn only(k: usize) -> Frag {
        Frag::Unproven {
            allowed: (0..2).map(|i| i == k).collect(),
            why: Why::NoChecker,
        }
    }

    #[test]
    fn continuation_fragments_inherit_the_surrounding_key() {
        assert_eq!(run(vec![p(0), u(), u(), p(0), u()], 2), Ok(vec![0; 5]));
        assert_eq!(run(vec![u(), u(), p(1), u()], 2), Ok(vec![1; 4]));
    }

    #[test]
    fn key_change_on_a_checked_fragment_is_fine() {
        assert_eq!(
            run(vec![p(0), u(), p(0), p(1), u()], 2),
            Ok(vec![0, 0, 0, 1, 1])
        );
        assert_eq!(run(vec![p(0), Frag::Free, p(1)], 2), Ok(vec![0, 0, 1]));
    }

    #[test]
    fn key_change_across_unchecked_fragments_is_refused() {
        let err = run(vec![p(0), u(), p(1)], 2).unwrap_err();
        assert!(err.contains("refusing to guess"), "{err}");
        assert!(err.contains("#1..=#1"), "{err}");
    }

    #[test]
    fn rejections_can_pin_the_switch_point() {
        assert_eq!(
            run(vec![p(0), only(0), only(1), p(1)], 2),
            Ok(vec![0, 0, 1, 1])
        );
        assert!(run(vec![p(0), only(1), only(0), p(1)], 2).is_err());
        assert!(run(vec![p(0), only(1)], 2).is_err());
    }

    #[test]
    fn without_any_checked_fragment_only_a_sole_survivor_is_taken() {
        assert_eq!(run(vec![only(1), u()], 2), Ok(vec![1, 1]));
        let err = run(vec![u(), u()], 2).unwrap_err();
        assert!(err.contains("cannot be told apart"), "{err}");
        assert_eq!(run(vec![Frag::Free, Frag::Free], 2), Ok(vec![0, 0]));
    }
}
