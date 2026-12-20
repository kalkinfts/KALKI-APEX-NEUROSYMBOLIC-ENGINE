// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

interface IFraudVerifier {
    /// @dev Must return true only for a sound proof that this exact channel voucher
    /// commits to an invalid execution under the verifier's published circuit.
    function verifyFraud(
        bytes32 channelId, uint64 nonce, uint256 amount, bytes32 stateHash, bytes calldata proof
    ) external view returns (bool);
}

contract SovereignComputeChannel is EIP712, ReentrancyGuard {
    using SafeERC20 for IERC20;

    enum Status { None, Open, Challenging, Closed, Slashed }

    struct Channel {
        address buyer;
        address provider;
        uint128 buyerEscrow;
        uint128 providerStake;
        uint128 latestAmount;
        uint64 latestNonce;
        bytes32 latestStateHash;
        uint64 challengeEndsAt;
        uint64 openedAt;
        Status status;
    }

    struct Voucher {
        uint64 nonce;
        uint128 cumulativeAmount;
        bytes32 stateHash;
    }

    bytes32 private constant VOUCHER_TYPEHASH =
        keccak256("Voucher(bytes32 channelId,uint64 nonce,uint128 cumulativeAmount,bytes32 stateHash)");
    uint64 public immutable challengePeriod;
    IERC20 public immutable token;
    IFraudVerifier public immutable fraudVerifier;
    mapping(bytes32 => Channel) public channels;

    event ChannelOpened(bytes32 indexed channelId, address indexed buyer, address indexed provider);
    event VoucherAccepted(bytes32 indexed channelId, uint64 nonce, uint128 cumulativeAmount);
    event ChannelFinalized(bytes32 indexed channelId, uint128 providerPayment);
    event ProviderSlashed(bytes32 indexed channelId, address indexed challenger, uint128 amount);

    error InvalidAddress();
    error InvalidAmount();
    error InvalidStatus();
    error InvalidVoucher();
    error ChallengeActive();
    error ChallengeExpired();
    error FraudNotProven();

    constructor(IERC20 token_, IFraudVerifier verifier_, uint64 challengePeriod_)
        EIP712("KALKI Lattice Compute Channel", "1")
    {
        if (address(token_) == address(0) || address(verifier_) == address(0)) revert InvalidAddress();
        if (challengePeriod_ == 0) revert InvalidAmount();
        token = token_;
        fraudVerifier = verifier_;
        challengePeriod = challengePeriod_;
    }

    function openChannel(address provider, uint128 buyerEscrow, uint128 providerStake, bytes32 salt)
        external nonReentrant returns (bytes32 channelId)
    {
        if (provider == address(0) || provider == msg.sender) revert InvalidAddress();
        if (buyerEscrow == 0 || providerStake == 0) revert InvalidAmount();
        channelId = keccak256(abi.encode(block.chainid, address(this), msg.sender, provider, salt));
        if (channels[channelId].status != Status.None) revert InvalidStatus();

        token.safeTransferFrom(msg.sender, address(this), buyerEscrow);
        token.safeTransferFrom(provider, address(this), providerStake);
        channels[channelId] = Channel({
            buyer: msg.sender,
            provider: provider,
            buyerEscrow: buyerEscrow,
            providerStake: providerStake,
            latestAmount: 0,
            latestNonce: 0,
            latestStateHash: bytes32(0),
            challengeEndsAt: 0,
            openedAt: uint64(block.timestamp),
            status: Status.Open
        });
        emit ChannelOpened(channelId, msg.sender, provider);
    }

    /// @notice Refund both parties if no voucher was ever accepted.
    function cancelUnstarted(bytes32 channelId) external nonReentrant {
        Channel storage c = channels[channelId];
        if (c.status != Status.Open || c.latestNonce != 0) revert InvalidStatus();
        if (block.timestamp <= uint256(c.openedAt) + challengePeriod) revert ChallengeActive();
        uint128 buyerRefund = c.buyerEscrow;
        uint128 providerReturn = c.providerStake;
        address buyer = c.buyer;
        address provider = c.provider;
        c.buyerEscrow = 0;
        c.providerStake = 0;
        c.status = Status.Closed;
        if (buyerRefund > 0) token.safeTransfer(buyer, buyerRefund);
        if (providerReturn > 0) token.safeTransfer(provider, providerReturn);
    }

    /// @notice Accepts a provider-signed cumulative voucher; anyone may relay it.
    /// EIP-712 binds the signature to this chain and contract domain.
    function submitVoucher(bytes32 channelId, Voucher calldata voucher, bytes calldata signature)
        external
    {
        Channel storage c = channels[channelId];
        if (c.status != Status.Open && c.status != Status.Challenging) revert InvalidStatus();
        if (voucher.nonce <= c.latestNonce || voucher.cumulativeAmount < c.latestAmount ||
            voucher.cumulativeAmount > c.buyerEscrow) revert InvalidVoucher();

        bytes32 structHash = keccak256(abi.encode(
            VOUCHER_TYPEHASH, channelId, voucher.nonce, voucher.cumulativeAmount, voucher.stateHash
        ));
        address signer = ECDSA.recover(_hashTypedDataV4(structHash), signature);
        if (signer != c.provider) revert InvalidVoucher();

        c.latestNonce = voucher.nonce;
        c.latestAmount = voucher.cumulativeAmount;
        c.latestStateHash = voucher.stateHash;
        c.challengeEndsAt = uint64(block.timestamp) + challengePeriod;
        c.status = Status.Challenging;
        emit VoucherAccepted(channelId, voucher.nonce, voucher.cumulativeAmount);
    }

    function challengeFraud(bytes32 channelId, bytes calldata proof) external nonReentrant {
        Channel storage c = channels[channelId];
        if (c.status != Status.Challenging) revert InvalidStatus();
        if (block.timestamp > c.challengeEndsAt) revert ChallengeExpired();
        bool proven = fraudVerifier.verifyFraud(
            channelId, c.latestNonce, c.latestAmount, c.latestStateHash, proof
        );
        if (!proven) revert FraudNotProven();

        uint128 refund = c.buyerEscrow;
        uint128 slash = c.providerStake;
        c.buyerEscrow = 0;
        c.providerStake = 0;
        c.status = Status.Slashed;
        token.safeTransfer(c.buyer, uint256(refund) + uint256(slash));
        emit ProviderSlashed(channelId, msg.sender, slash);
    }

    function finalize(bytes32 channelId) external nonReentrant {
        Channel storage c = channels[channelId];
        if (c.status != Status.Challenging) revert InvalidStatus();
        if (block.timestamp <= c.challengeEndsAt) revert ChallengeActive();

        uint128 payment = c.latestAmount;
        uint128 buyerRefund = c.buyerEscrow - payment;
        uint128 stakeReturn = c.providerStake;
        address buyer = c.buyer;
        address provider = c.provider;
        c.buyerEscrow = 0;
        c.providerStake = 0;
        c.status = Status.Closed;
        if (payment > 0) token.safeTransfer(provider, payment);
        if (buyerRefund > 0) token.safeTransfer(buyer, buyerRefund);
        if (stakeReturn > 0) token.safeTransfer(provider, stakeReturn);
        emit ChannelFinalized(channelId, payment);
    }
}
