// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SovereignComputeChannel, IFraudVerifier} from "../contracts/SovereignComputeChannel.sol";

interface Vm {
    function addr(uint256 privateKey) external returns (address);
    function sign(uint256 privateKey, bytes32 digest) external returns (uint8 v, bytes32 r, bytes32 s);
    function prank(address) external;
    function warp(uint256) external;
    function expectRevert(bytes4) external;
}

contract MockToken is IERC20 {
    mapping(address => uint256) public override balanceOf;
    mapping(address => mapping(address => uint256)) public override allowance;
    uint256 public override totalSupply;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
        totalSupply += amount;
        emit Transfer(address(0), to, amount);
    }
    function approve(address spender, uint256 amount) external override returns (bool) {
        allowance[msg.sender][spender] = amount;
        emit Approval(msg.sender, spender, amount);
        return true;
    }
    function transfer(address to, uint256 amount) external override returns (bool) {
        require(balanceOf[msg.sender] >= amount, "balance");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        emit Transfer(msg.sender, to, amount);
        return true;
    }
    function transferFrom(address from, address to, uint256 amount) external override returns (bool) {
        require(balanceOf[from] >= amount, "balance");
        require(allowance[from][msg.sender] >= amount, "allowance");
        allowance[from][msg.sender] -= amount;
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        emit Transfer(from, to, amount);
        return true;
    }
}

contract MockFraudVerifier is IFraudVerifier {
    function verifyFraud(bytes32, uint64, uint256, bytes32, bytes calldata proof)
        external pure returns (bool)
    {
        return keccak256(proof) == keccak256(hex"01");
    }
}

contract SovereignComputeChannelTest {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    uint256 private constant BUYER_KEY = 0xA11CE;
    uint256 private constant PROVIDER_KEY = 0xB0B;
    address private buyer;
    address private provider;
    MockToken private token;
    SovereignComputeChannel private channel;

    function setUp() public {
        buyer = vm.addr(BUYER_KEY);
        provider = vm.addr(PROVIDER_KEY);
        token = new MockToken();
        MockFraudVerifier verifier = new MockFraudVerifier();
        channel = new SovereignComputeChannel(IERC20(address(token)), verifier, 1 days);
        token.mint(buyer, 1_000);
        token.mint(provider, 1_000);
        vm.prank(buyer);
        token.approve(address(channel), type(uint256).max);
        vm.prank(provider);
        token.approve(address(channel), type(uint256).max);
    }

    function _open() private returns (bytes32 id) {
        vm.prank(buyer);
        id = channel.openChannel(provider, 500, 100, bytes32(uint256(1)));
    }

    function _voucher(bytes32 id, uint64 nonce, uint128 amount, bytes32 stateHash)
        private returns (SovereignComputeChannel.Voucher memory v, bytes memory signature)
    {
        return _voucherWithSigner(id, nonce, amount, stateHash, PROVIDER_KEY);
    }

    function _voucherWithSigner(
        bytes32 id,
        uint64 nonce,
        uint128 amount,
        bytes32 stateHash,
        uint256 signerKey
    ) private returns (SovereignComputeChannel.Voucher memory v, bytes memory signature) {
        v = SovereignComputeChannel.Voucher(nonce, amount, stateHash);
        bytes32 domain = keccak256(abi.encode(
            keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
            keccak256("KALKI Lattice Compute Channel"), keccak256("1"), block.chainid, address(channel)
        ));
        bytes32 typeHash = keccak256(
            "Voucher(bytes32 channelId,uint64 nonce,uint128 cumulativeAmount,bytes32 stateHash)"
        );
        bytes32 structHash = keccak256(abi.encode(typeHash, id, nonce, amount, stateHash));
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", domain, structHash));
        (uint8 vSig, bytes32 r, bytes32 s) = vm.sign(signerKey, digest);
        signature = abi.encodePacked(r, s, vSig);
    }

    function testUnstartedChannelCanBeCancelledAfterTimeout() public {
        bytes32 id = _open();
        vm.warp(block.timestamp + 1 days + 1);
        channel.cancelUnstarted(id);
        require(token.balanceOf(buyer) == 1_000, "buyer escrow refunded");
        require(token.balanceOf(provider) == 1_000, "provider stake returned");
    }

    function testVoucherCanFinalizeAndPaysProvider() public {
        bytes32 id = _open();
        (SovereignComputeChannel.Voucher memory v, bytes memory sig) =
            _voucher(id, 1, 120, keccak256("result"));
        vm.prank(buyer);
        channel.submitVoucher(id, v, sig);
        vm.warp(block.timestamp + 1 days + 1);
        channel.finalize(id);
        require(token.balanceOf(provider) == 1_120, "provider payout and stake return");
        require(token.balanceOf(buyer) == 880, "buyer remainder");
    }

    function testBuyerSignedVoucherIsRejected() public {
        bytes32 id = _open();
        (SovereignComputeChannel.Voucher memory v, bytes memory sig) =
            _voucherWithSigner(id, 1, 120, keccak256("result"), BUYER_KEY);
        vm.expectRevert(SovereignComputeChannel.InvalidVoucher.selector);
        channel.submitVoucher(id, v, sig);
    }

    function testFraudProofReturnsEscrowAndSlashesProviderStake() public {
        bytes32 id = _open();
        (SovereignComputeChannel.Voucher memory v, bytes memory sig) =
            _voucher(id, 1, 120, keccak256("bad-result"));
        vm.prank(buyer);
        channel.submitVoucher(id, v, sig);
        channel.challengeFraud(id, hex"01");
        require(token.balanceOf(buyer) == 1_100, "buyer escrow and slash returned");
        require(token.balanceOf(provider) == 900, "provider stake slashed");
    }
}
