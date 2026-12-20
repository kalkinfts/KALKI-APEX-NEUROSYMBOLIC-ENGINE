;; Tiny guest demonstrating the merge-policy contract, not a general AST parser.
;; Memory words: 0=left path, 4=right path, 8=causal flags,
;; 12=resolution-parent flags, 16=left value, 20=right value,
;; 24=resolution value, 28=output status, 32=selected value.
;; Causal bit 0 means left descends from right; bit 1 means right descends from left.
;; The sample resolves two concurrent writes by including both parents.
(module
  (memory (export "memory") 1)
  (data (i32.const 0)
    "\01\00\00\00" "\01\00\00\00"
    "\00\00\00\00" "\03\00\00\00"
    "\0a\00\00\00" "\14\00\00\00" "\1e\00\00\00")
  (func (export "converge") (result i32)
    (local $same i32)
    (local $causal i32)
    (local $resolution i32)
    (local.set $same (i32.eq (i32.load (i32.const 0)) (i32.load (i32.const 4))))
    (local.set $causal (i32.and (i32.load (i32.const 8)) (i32.const 3)))
    (local.set $resolution (i32.and (i32.load (i32.const 12)) (i32.const 3)))
    (if (i32.eqz (local.get $same))
      (then
        (i32.store (i32.const 28) (i32.const 0))
        (i32.store (i32.const 32) (i32.load (i32.const 16)))
        (return (i32.const 0))))
    (if (i32.ne (i32.and (local.get $causal) (i32.const 1)) (i32.const 0))
      (then
        (i32.store (i32.const 28) (i32.const 0))
        (i32.store (i32.const 32) (i32.load (i32.const 16)))
        (return (i32.const 0))))
    (if (i32.ne (i32.and (local.get $causal) (i32.const 2)) (i32.const 0))
      (then
        (i32.store (i32.const 28) (i32.const 0))
        (i32.store (i32.const 32) (i32.load (i32.const 20)))
        (return (i32.const 0))))
    (if (i32.eq (local.get $resolution) (i32.const 3))
      (then
        (i32.store (i32.const 28) (i32.const 0))
        (i32.store (i32.const 32) (i32.load (i32.const 24)))
        (return (i32.const 0))))
    (i32.store (i32.const 28) (i32.const 1))
    (i32.store (i32.const 32) (i32.const 0))
    (i32.const 1))
)
