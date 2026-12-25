;; The error-watcher template (PRD §11.8, §16): fingerprints errors and dispatches defect reports.
;;
;; Input: the arguments of one `ratatoskr.error-watcher.watch` request, the canonical encoding of
;; {steps, target, expected, observed, severity} (the order RCE gives those keys).
;; Fingerprint: 64-bit FNV-1a of `target` and `observed`, in which a run of digits that does not
;; follow a letter counts as one `#`, so line numbers, times and process IDs do not split one
;; error into many while an error code such as E0308 still tells two errors apart.
;; State: 256 slots of {fingerprint, occurrences}, both little-endian 64-bit. A slot belongs to
;; the last fingerprint that fell on it: a collision restarts a count and never merges two errors.
;; Output, for the `defect-report` destination: fingerprint and occurrences (little-endian),
;; then the input unchanged. It is written for the first occurrence, and again for the 4th, 8th,
;; 16th and every further doubling, which the endpoint escalates. Other occurrences only count.
;; Returns the occurrence count.
;;
;; The daemon ships `error-watcher.wasm`, which the `wat` crate assembles from this file. After a
;; change here, `RTK_BLESS_GOLDEN=1 cargo test -p rtk-wasm --test error_watcher` writes it again;
;; without the variable the same test fails while the two differ.
(module
  (import "rtk" "plaintext_len" (func $plaintext_len (param i64 i64 i64) (result i64)))
  (import "rtk" "plaintext_read" (func $plaintext_read (param i64 i64 i64) (result i64)))
  (import "rtk" "state_len" (func $state_len (param i64 i64 i64) (result i64)))
  (import "rtk" "state_read" (func $state_read (param i64 i64 i64) (result i64)))
  (import "rtk" "state_write" (func $state_write (param i64 i64 i64) (result i64)))
  (import "rtk" "emit" (func $emit (param i64 i64 i64) (result i64)))
  ;; 0..4096: the state. 4096: the output, whose input part starts at 4112.
  (memory (export "memory") 2)
  (global $at (mut i32) (i32.const 0))
  (global $end (mut i32) (i32.const 0))
  (global $hash (mut i64) (i64.const 0xcbf29ce484222325))

  (func $byte (result i32)
    (if (i32.ge_u (global.get $at) (global.get $end)) (then (unreachable)))
    (i32.load8_u (global.get $at))
    (global.set $at (i32.add (global.get $at) (i32.const 1))))
  ;; A length or count: at most three bytes, more than any input this module accepts.
  (func $varint (result i32) (local $b i32) (local $n i32) (local $shift i32)
    (loop $more
      (local.set $b (call $byte))
      (local.set $n (i32.or (local.get $n)
        (i32.shl (i32.and (local.get $b) (i32.const 0x7f)) (local.get $shift))))
      (local.set $shift (i32.add (local.get $shift) (i32.const 7)))
      (if (i32.gt_u (local.get $shift) (i32.const 21)) (then (unreachable)))
      (br_if $more (i32.and (local.get $b) (i32.const 0x80))))
    (local.get $n))
  (func $skip
    (local $n i32)
    (local.set $n (call $varint))
    (global.set $at (i32.add (global.get $at) (local.get $n)))
    (if (i32.gt_u (global.get $at) (global.get $end)) (then (unreachable))))
  (func $mix (param $b i32)
    (global.set $hash (i64.mul
      (i64.xor (global.get $hash) (i64.extend_i32_u (local.get $b)))
      (i64.const 0x100000001b3))))
  ;; Fold one string into the fingerprint, and a separator no string contains.
  (func $fold (local $left i32) (local $b i32) (local $letter i32) (local $digits i32)
    (local.set $left (call $varint))
    (block $done
      (loop $next
        (br_if $done (i32.eqz (local.get $left)))
        (local.set $left (i32.sub (local.get $left) (i32.const 1)))
        (local.set $b (call $byte))
        (if (i32.and
              (i32.lt_u (i32.sub (local.get $b) (i32.const 48)) (i32.const 10))
              (i32.eqz (local.get $letter)))
          (then
            (if (i32.eqz (local.get $digits)) (then (call $mix (i32.const 35))))
            (local.set $digits (i32.const 1)))
          (else
            (local.set $digits (i32.const 0))
            ;; A digit after a letter belongs to that word, and so does the next one.
            (local.set $letter (i32.or
              (i32.lt_u (i32.sub (i32.or (local.get $b) (i32.const 32)) (i32.const 97))
                (i32.const 26))
              (i32.lt_u (i32.sub (local.get $b) (i32.const 48)) (i32.const 10))))
            (call $mix (local.get $b))))
        (br $next)))
    (call $mix (i32.const 255)))

  (func (export "run") (result i32)
    (local $len i32) (local $steps i32) (local $slot i32) (local $count i64)
    (local.set $len (i32.wrap_i64
      (call $plaintext_len (i64.const 0) (i64.const 0) (i64.const 0))))
    (if (i32.gt_u (local.get $len) (i32.const 65536)) (then (unreachable)))
    (drop (call $plaintext_read (i64.const 4112) (i64.const 0)
      (i64.extend_i32_u (local.get $len))))
    (global.set $at (i32.const 4112))
    (global.set $end (i32.add (i32.const 4112) (local.get $len)))
    (if (i32.ne (call $varint) (i32.const 5)) (then (unreachable)))
    (call $skip) ;; "steps"
    (local.set $steps (call $varint))
    (block $read
      (loop $step
        (br_if $read (i32.eqz (local.get $steps)))
        (call $skip)
        (local.set $steps (i32.sub (local.get $steps) (i32.const 1)))
        (br $step)))
    (call $skip) ;; "target"
    (call $fold)
    (call $skip) ;; "expected"
    (call $skip)
    (call $skip) ;; "observed"
    (call $fold)

    (if (i64.eq (call $state_len (i64.const 0) (i64.const 0) (i64.const 0)) (i64.const 4096))
      (then (drop (call $state_read (i64.const 0) (i64.const 0) (i64.const 4096)))))
    (local.set $slot (i32.shl
      (i32.and (i32.wrap_i64 (global.get $hash)) (i32.const 255)) (i32.const 4)))
    (if (i64.eq (i64.load (local.get $slot)) (global.get $hash))
      (then (local.set $count (i64.load offset=8 (local.get $slot)))))
    (local.set $count (i64.add (local.get $count) (i64.const 1)))
    (i64.store (local.get $slot) (global.get $hash))
    (i64.store offset=8 (local.get $slot) (local.get $count))
    (drop (call $state_write (i64.const 0) (i64.const 4096) (i64.const 0)))

    (if (i32.or
          (i64.eq (local.get $count) (i64.const 1))
          (i32.and
            (i64.ge_u (local.get $count) (i64.const 4))
            (i64.eq (i64.popcnt (local.get $count)) (i64.const 1))))
      (then
        (i64.store (i32.const 4096) (global.get $hash))
        (i64.store (i32.const 4104) (local.get $count))
        (drop (call $emit (i64.const 4096)
          (i64.extend_i32_u (i32.add (local.get $len) (i32.const 16))) (i64.const 0)))))
    (i32.wrap_i64 (local.get $count)))

  (func (export "health_check") (result i32) (i32.const 0))
  (func (export "export_state") (result i32) (i32.const 0))
  ;; Accept a table of this layout or none; anything else is another module's state.
  (func (export "migrate") (result i32) (local $len i64)
    (local.set $len (call $state_len (i64.const 0) (i64.const 0) (i64.const 0)))
    (i32.eqz (i32.or
      (i64.eqz (local.get $len))
      (i64.eq (local.get $len) (i64.const 4096))))))
