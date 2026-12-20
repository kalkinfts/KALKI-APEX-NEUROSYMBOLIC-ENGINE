# AGES mathematical review

## Communication overlap

For payload size M bytes and measured effective bandwidth B bytes/s, ideal transfer time is M/B. If a measured overlap window Omega covers that interval, the exposed communication component may approach zero in a pipeline model. This is conditional; DMA setup, synchronization, cache effects, contention, and dependencies remain.

## Example payload

For d = 8192, s = 128, and 4-bit values:

M = d * s * 0.5 = 524,288 bytes (512 KiB).

At a nominal 128 GB/s decimal bandwidth, ideal serialization time is about 4.10 microseconds. This excludes protocol and topology overhead and does not establish a measured CXL rate on a particular machine.

## Distributed convergence

A Banach fixed-point argument requires a well-defined self-map on a complete metric space and a contraction bound for that map. The supplied weighted state update does not establish such a contraction. Non-convex asynchronous SGD results require explicit assumptions, typically smoothness, bounded variance, learning-rate conditions, bounded delay, and compressor/error-feedback analysis. Those assumptions and a derivation are not supplied, so no convergence rate is claimed.

## Energy and channel models

B log2(1 + SNR) is an idealized Shannon upper bound. The expression C_eff * V^2 * f is a simplified dynamic-power model. Neither by itself yields an Euler-Lagrange optimum or a guaranteed thermal policy.
