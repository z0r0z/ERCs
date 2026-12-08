// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {PQRecoveryRegistry} from "./PQRecoveryRegistry.sol";

contract PQRecoveryRegistryTest is Test {
    PQRecoveryRegistry reg;
    address alice = makeAddr("alice");
    address attacker = makeAddr("attacker");
    bytes pk = hex"aabbccdd";
    bytes32 constant S1 = keccak256("secret-1");
    bytes32 constant S2 = keccak256("secret-2");

    function setUp() public {
        reg = new PQRecoveryRegistry();
        vm.warp(1_000_000);
    }

    function _register() internal returns (bytes32 c) {
        c = reg.commitmentOf(1, pk);
        bytes32 r = reg.rotationHashOf(alice, S1); // compute before prank: a view call would consume it
        vm.prank(alice);
        reg.register(1, c, r);
    }

    function test_commitmentFormat() public view {
        assertEq(reg.commitmentOf(1, pk), keccak256(abi.encodePacked(uint8(1), pk)));
    }

    function test_register() public {
        bytes32 c = _register();
        PQRecoveryRegistry.Entry memory e = reg.entryOf(alice);
        assertEq(e.commitment, c);
        assertEq(e.alg, 1);
        assertEq(e.registeredAt, 1_000_000);
        assertTrue(reg.registeredBy(alice, 1_000_000));
        assertFalse(reg.registeredBy(alice, 999_999));
        assertFalse(reg.registeredBy(attacker, 1e9));
    }

    function test_registerOnce_ecdsaCannotOverwrite() public {
        bytes32 c = _register();
        bytes32 r = reg.entryOf(alice).rotationHash;
        // Models a quantum attacker who can sign as alice: a second register never changes the entry. A different
        // commitment is only recorded as a dispute; the same one is refused.
        vm.warp(block.timestamp + 5);
        vm.prank(alice);
        reg.register(1, bytes32(uint256(1)), bytes32(uint256(2)));
        PQRecoveryRegistry.Entry memory e = reg.entryOf(alice);
        assertEq(e.commitment, c);
        assertEq(e.rotationHash, r);
        assertEq(e.registeredAt, 1_000_000);
        assertEq(e.contestedAt, 1_000_005);
        // Later disputes keep the first dispute time.
        vm.warp(block.timestamp + 5);
        vm.prank(alice);
        reg.register(2, bytes32(uint256(3)), 0);
        assertEq(reg.entryOf(alice).contestedAt, 1_000_005);
        vm.prank(alice);
        vm.expectRevert(PQRecoveryRegistry.AlreadyRegistered.selector);
        reg.register(1, c, 0);
    }

    function test_keyAuthorized_directTx() public {
        // tx.origin == msg.sender: the account's own key signed the transaction.
        vm.prank(alice, alice);
        reg.register(1, bytes32(uint256(1)), 0);
        assertTrue(reg.entryOf(alice).keyAuthorized);
    }

    function test_keyAuthorized_viaContractCode() public {
        // A call that reaches register through code (tx.origin != account) is recorded as not key-authorized.
        vm.prank(alice, attacker);
        reg.register(1, bytes32(uint256(1)), 0);
        assertFalse(reg.entryOf(alice).keyAuthorized);
    }

    function test_badInput() public {
        vm.startPrank(alice);
        vm.expectRevert(PQRecoveryRegistry.BadInput.selector);
        reg.register(0, bytes32(uint256(1)), bytes32(uint256(1)));
        vm.expectRevert(PQRecoveryRegistry.BadInput.selector);
        reg.register(1, 0, bytes32(uint256(1)));
    }

    function test_zeroRotationHashIsPermanent() public {
        vm.prank(alice);
        reg.register(1, bytes32(uint256(1)), 0);
        bytes32 c2 = reg.commitmentOf(2, hex"1234");
        bytes32 next = reg.rotationHashOf(alice, S1);
        // No secret hashes to zero, so nothing can ever rotate it, whatever the next hash.
        reg.seal(reg.sealOf(alice, 2, c2, next, S1));
        reg.seal(reg.sealOf(alice, 2, c2, 0, S1));
        vm.warp(block.timestamp + reg.ROTATION_DELAY());
        vm.expectRevert(PQRecoveryRegistry.WrongSecret.selector);
        reg.rotate(alice, 2, c2, next, S1);
        vm.expectRevert(PQRecoveryRegistry.WrongSecret.selector);
        reg.rotate(alice, 2, c2, 0, S1);
    }

    function test_rotateToPermanent() public {
        _register();
        bytes32 c2 = reg.commitmentOf(2, hex"1234");
        reg.seal(reg.sealOf(alice, 2, c2, 0, S1));
        vm.warp(block.timestamp + reg.ROTATION_DELAY());
        reg.rotate(alice, 2, c2, 0, S1);
        assertEq(reg.entryOf(alice).rotationHash, 0);
    }

    // ---- registerFor ----

    function _digest(address account, uint8 alg, bytes32 c, bytes32 r, uint256 deadline) internal view returns (bytes32) {
        bytes32 sh = keccak256(abi.encode(reg.REGISTER_TYPEHASH(), account, alg, c, r, deadline));
        return keccak256(abi.encodePacked("\x19\x01", reg.domainSeparator(), sh));
    }

    function _sign(uint256 pk, bytes32 d) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, d);
        return abi.encodePacked(r, s, v);
    }

    function test_registerFor_eoa() public {
        (address bob, uint256 pk) = makeAddrAndKey("bob");
        bytes32 c = reg.commitmentOf(1, hex"ab");
        bytes32 r = reg.rotationHashOf(bob, S1);
        uint256 dl = block.timestamp + 1 hours;
        bytes memory sig = _sign(pk, _digest(bob, 1, c, r, dl));
        vm.prank(attacker); // a relayer pays
        reg.registerFor(bob, 1, c, r, dl, sig);
        assertEq(reg.entryOf(bob).commitment, c);
        assertTrue(reg.entryOf(bob).keyAuthorized);
        // Replay is impossible: the account is registered.
        vm.expectRevert(PQRecoveryRegistry.AlreadyRegistered.selector);
        reg.registerFor(bob, 1, c, r, dl, sig);
    }

    function test_registerFor_wrongSignerOrFieldsRejected() public {
        (address bob,) = makeAddrAndKey("bob");
        (, uint256 evePk) = makeAddrAndKey("eve");
        (, uint256 bobPk) = makeAddrAndKey("bob");
        uint256 dl = block.timestamp + 1 hours;
        bytes memory sig = _sign(evePk, _digest(bob, 1, bytes32(uint256(5)), bytes32(uint256(6)), dl));
        vm.expectRevert(PQRecoveryRegistry.BadSignature.selector);
        reg.registerFor(bob, 1, bytes32(uint256(5)), bytes32(uint256(6)), dl, sig);
        // Bob's signature does not carry over to a different commitment.
        sig = _sign(bobPk, _digest(bob, 1, bytes32(uint256(5)), bytes32(uint256(6)), dl));
        vm.expectRevert(PQRecoveryRegistry.BadSignature.selector);
        reg.registerFor(bob, 1, bytes32(uint256(7)), bytes32(uint256(6)), dl, sig);
    }

    function test_registerFor_expired() public {
        (address bob, uint256 pk) = makeAddrAndKey("bob");
        uint256 dl = block.timestamp - 1;
        bytes memory sig = _sign(pk, _digest(bob, 1, bytes32(uint256(5)), bytes32(uint256(6)), dl));
        vm.expectRevert(PQRecoveryRegistry.BadDeadline.selector);
        reg.registerFor(bob, 1, bytes32(uint256(5)), bytes32(uint256(6)), dl, sig);
    }

    function test_registerFor_highSRejected() public {
        (address bob, uint256 pk) = makeAddrAndKey("bob");
        uint256 dl = block.timestamp + 1 hours;
        bytes32 d = _digest(bob, 1, bytes32(uint256(5)), bytes32(uint256(6)), dl);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, d);
        uint256 n = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141;
        bytes memory mall = abi.encodePacked(r, bytes32(n - uint256(s)), v == 27 ? uint8(28) : uint8(27));
        vm.expectRevert(PQRecoveryRegistry.BadSignature.selector);
        reg.registerFor(bob, 1, bytes32(uint256(5)), bytes32(uint256(6)), dl, mall);
    }

    function test_registerFor_crossChainRejected() public {
        (address bob, uint256 pk) = makeAddrAndKey("bob");
        uint256 dl = block.timestamp + 1 hours;
        bytes memory sig = _sign(pk, _digest(bob, 1, bytes32(uint256(5)), bytes32(uint256(6)), dl));
        vm.chainId(10);
        vm.expectRevert(PQRecoveryRegistry.BadSignature.selector);
        reg.registerFor(bob, 1, bytes32(uint256(5)), bytes32(uint256(6)), dl, sig);
    }

    function test_registerFor_erc1271() public {
        Wallet1271 w = new Wallet1271();
        uint256 dl = block.timestamp + 1 hours;
        w.approve(_digest(address(w), 1, bytes32(uint256(5)), bytes32(uint256(6)), dl));
        reg.registerFor(address(w), 1, bytes32(uint256(5)), bytes32(uint256(6)), dl, hex"");
        assertEq(reg.entryOf(address(w)).commitment, bytes32(uint256(5)));
        assertFalse(reg.entryOf(address(w)).keyAuthorized);
        // A digest the wallet did not approve is refused.
        vm.expectRevert(PQRecoveryRegistry.BadSignature.selector);
        reg.registerFor(address(w), 1, bytes32(uint256(5)), bytes32(uint256(6)), dl + 1, hex"");
    }

    function test_registerFor_noCodeNoSigFails() public {
        vm.expectRevert(PQRecoveryRegistry.BadSignature.selector);
        reg.registerFor(alice, 1, bytes32(uint256(5)), bytes32(uint256(6)), block.timestamp, hex"");
    }

    function test_registerFor_reverting1271Fails() public {
        Revert1271 w = new Revert1271();
        vm.expectRevert(PQRecoveryRegistry.BadSignature.selector);
        reg.registerFor(address(w), 1, bytes32(uint256(5)), bytes32(uint256(6)), block.timestamp, hex"");
    }

    function test_registerFor_deadlineCap() public {
        (address bob, uint256 pk) = makeAddrAndKey("bob");
        uint256 dl = block.timestamp + reg.MAX_SIGNATURE_LIFETIME();
        bytes memory sig = _sign(pk, _digest(bob, 1, bytes32(uint256(5)), bytes32(uint256(6)), dl));
        vm.expectRevert(PQRecoveryRegistry.BadDeadline.selector);
        reg.registerFor(bob, 1, bytes32(uint256(5)), bytes32(uint256(6)), dl, sig);
        dl = block.timestamp + reg.MAX_SIGNATURE_LIFETIME() - 1;
        sig = _sign(pk, _digest(bob, 1, bytes32(uint256(5)), bytes32(uint256(6)), dl));
        reg.registerFor(bob, 1, bytes32(uint256(5)), bytes32(uint256(6)), dl, sig);
    }

    function test_registerFor_7702EoaUsesItsKey() public {
        (address bob, uint256 pk) = makeAddrAndKey("bob");
        Wallet1271 delegate = new Wallet1271();
        vm.etch(bob, abi.encodePacked(hex"ef0100", address(delegate)));
        uint256 dl = block.timestamp + 1 hours;
        bytes32 d = _digest(bob, 1, bytes32(uint256(5)), bytes32(uint256(6)), dl);
        // The delegate approving the digest is not enough: a 7702 EOA must sign with its own key.
        Wallet1271(bob).approve(d);
        vm.expectRevert(PQRecoveryRegistry.BadSignature.selector);
        reg.registerFor(bob, 1, bytes32(uint256(5)), bytes32(uint256(6)), dl, hex"");
        reg.registerFor(bob, 1, bytes32(uint256(5)), bytes32(uint256(6)), dl, _sign(pk, d));
        assertTrue(reg.entryOf(bob).keyAuthorized);
    }

    function test_spentHashMarked() public {
        _register();
        bytes32 h1 = reg.rotationHashOf(alice, S1);
        bytes32 c2 = reg.commitmentOf(2, hex"1234");
        bytes32 next = reg.rotationHashOf(alice, S2);
        reg.seal(reg.sealOf(alice, 2, c2, next, S1));
        vm.warp(block.timestamp + reg.ROTATION_DELAY());
        reg.rotate(alice, 2, c2, next, S1);
        assertTrue(reg.spent(h1));
        assertFalse(reg.spent(next));
    }

    /// The layout a fork reads from state, exactly as the ERC specifies it.
    function test_storageLayoutPacked() public {
        vm.prank(alice, alice);
        reg.register(0x11, bytes32(uint256(0xc0)), bytes32(uint256(0xd0)));
        vm.warp(block.timestamp + 3);
        vm.prank(alice);
        reg.register(0x12, bytes32(uint256(0xc1)), 0); // dispute
        bytes32 base = keccak256(abi.encode(alice, uint256(0)));
        assertEq(vm.load(address(reg), base), bytes32(uint256(0xc0)));
        assertEq(vm.load(address(reg), bytes32(uint256(base) + 1)), bytes32(uint256(0xd0)));
        uint256 w = uint256(vm.load(address(reg), bytes32(uint256(base) + 2)));
        assertEq(uint64(w), 1_000_000); // registeredAt, bits 0-63
        assertEq(uint64(w >> 64), 1_000_000); // updatedAt, bits 64-127
        assertEq(uint32(w >> 128), 0); // nonce, bits 128-159
        assertEq(uint8(w >> 160), 0x11); // alg, bits 160-167
        assertEq(uint8(w >> 168), 1); // keyAuthorized, bits 168-175
        assertEq(uint64(w >> 176), 1_000_003); // contestedAt, bits 176-239
        assertEq(w >> 240, 0);
        bytes32 sh = bytes32(uint256(0x5ea1));
        reg.seal(sh);
        assertEq(uint256(vm.load(address(reg), keccak256(abi.encode(sh, uint256(1))))), block.timestamp);
    }

    function test_entriesOf() public {
        bytes32 c = _register();
        address[] memory a = new address[](2);
        a[0] = alice; a[1] = attacker;
        PQRecoveryRegistry.Entry[] memory es = reg.entriesOf(a);
        assertEq(es[0].commitment, c);
        assertEq(es[1].registeredAt, 0);
    }

    function test_rotate() public {
        _register();
        bytes32 c2 = reg.commitmentOf(2, hex"1234");
        bytes32 next = reg.rotationHashOf(alice, S2);
        reg.seal(reg.sealOf(alice, 2, c2, next, S1));
        vm.warp(block.timestamp + reg.ROTATION_DELAY());
        vm.prank(attacker); // a sponsor may submit; the secret is the authority
        reg.rotate(alice, 2, c2, next, S1);
        PQRecoveryRegistry.Entry memory e = reg.entryOf(alice);
        assertEq(e.commitment, c2);
        assertEq(e.alg, 2);
        assertEq(e.nonce, 1);
        assertEq(e.registeredAt, 1_000_000); // the cutoff anchor never moves
        assertEq(e.rotationHash, next);
    }

    function test_rotate_wrongSecret() public {
        _register();
        bytes32 c2 = reg.commitmentOf(2, hex"1234");
        bytes32 next = reg.rotationHashOf(alice, S2);
        reg.seal(reg.sealOf(alice, 2, c2, next, S2));
        vm.warp(block.timestamp + reg.ROTATION_DELAY());
        vm.expectRevert(PQRecoveryRegistry.WrongSecret.selector);
        reg.rotate(alice, 2, c2, next, S2);
    }

    function test_rotate_needsAgedSeal() public {
        _register();
        bytes32 c2 = reg.commitmentOf(2, hex"1234");
        bytes32 next = reg.rotationHashOf(alice, S2);
        vm.expectRevert(PQRecoveryRegistry.SealTooYoung.selector);
        reg.rotate(alice, 2, c2, next, S1);
        reg.seal(reg.sealOf(alice, 2, c2, next, S1));
        vm.warp(block.timestamp + reg.ROTATION_DELAY() - 1);
        vm.expectRevert(PQRecoveryRegistry.SealTooYoung.selector);
        reg.rotate(alice, 2, c2, next, S1);
    }

    /// The attacker sees S1 in the owner's reveal and seals their own key. Their seal is too young, and once
    /// the owner's reveal lands S1 is spent, so the attacker's seal is useless.
    function test_frontrunRevealFails() public {
        _register();
        bytes32 c2 = reg.commitmentOf(2, hex"1234");
        bytes32 next = reg.rotationHashOf(alice, S2);
        reg.seal(reg.sealOf(alice, 2, c2, next, S1));
        vm.warp(block.timestamp + reg.ROTATION_DELAY());

        bytes32 cA = reg.commitmentOf(2, hex"dead");
        bytes32 nextA = reg.rotationHashOf(alice, keccak256("attacker"));
        reg.seal(reg.sealOf(alice, 2, cA, nextA, S1));
        vm.expectRevert(PQRecoveryRegistry.SealTooYoung.selector);
        reg.rotate(alice, 2, cA, nextA, S1);

        reg.rotate(alice, 2, c2, next, S1);
        vm.warp(block.timestamp + reg.ROTATION_DELAY());
        vm.expectRevert(PQRecoveryRegistry.WrongSecret.selector);
        reg.rotate(alice, 2, cA, nextA, S1);
    }

    function test_staleSealRejectedAfterRotation() public {
        _register();
        // A seal for the secret-2 epoch, made before secret 2 became live.
        bytes32 c3 = reg.commitmentOf(3, hex"33");
        bytes32 next3 = reg.rotationHashOf(alice, keccak256("s3"));
        reg.seal(reg.sealOf(alice, 3, c3, next3, S2));

        bytes32 c2 = reg.commitmentOf(2, hex"1234");
        bytes32 next = reg.rotationHashOf(alice, S2);
        reg.seal(reg.sealOf(alice, 2, c2, next, S1));
        vm.warp(block.timestamp + reg.ROTATION_DELAY());
        reg.rotate(alice, 2, c2, next, S1);

        vm.warp(block.timestamp + reg.ROTATION_DELAY());
        vm.expectRevert(PQRecoveryRegistry.SealPredatesUpdate.selector);
        reg.rotate(alice, 3, c3, next3, S2);
    }

    function test_rotationHashBindsAccountAndChain() public {
        assertTrue(reg.rotationHashOf(alice, S1) != reg.rotationHashOf(attacker, S1));
        bytes32 h = reg.rotationHashOf(alice, S1);
        vm.chainId(10);
        assertTrue(reg.rotationHashOf(alice, S1) != h);
    }

    /// No secret other than the registered one rotates the entry, even with a correctly aged seal.
    function testFuzz_wrongSecretNeverRotates(bytes32 guess) public {
        vm.assume(guess != S1 && guess != 0);
        _register();
        bytes32 c2 = reg.commitmentOf(2, hex"1234");
        bytes32 next = reg.rotationHashOf(alice, S2);
        reg.seal(reg.sealOf(alice, 2, c2, next, guess));
        vm.warp(block.timestamp + reg.ROTATION_DELAY());
        vm.expectRevert(PQRecoveryRegistry.WrongSecret.selector);
        reg.rotate(alice, 2, c2, next, guess);
    }

    /// Registering from any other address never touches alice's entry.
    function testFuzz_registerOnlyWritesSender(address other, bytes32 c, bytes32 r) public {
        vm.assume(other != alice && other != address(0) && c != 0);
        bytes32 mine = _register();
        vm.prank(other);
        reg.register(3, c, r);
        assertEq(reg.entryOf(alice).commitment, mine);
        assertEq(reg.entryOf(other).commitment, c);
    }

    function test_doubleSeal() public {
        reg.seal(bytes32(uint256(7)));
        vm.expectRevert(PQRecoveryRegistry.AlreadySealed.selector);
        reg.seal(bytes32(uint256(7)));
    }
}

contract Wallet1271 {
    mapping(bytes32 => bool) public ok;
    function approve(bytes32 d) external { ok[d] = true; }
    function isValidSignature(bytes32 d, bytes calldata) external view returns (bytes4) {
        return ok[d] ? bytes4(0x1626ba7e) : bytes4(0xffffffff);
    }
}

contract Revert1271 {
    function isValidSignature(bytes32, bytes calldata) external pure returns (bytes4) { revert(); }
}

contract PQRecoveryRegistryHardeningTest is Test {
    PQRecoveryRegistry reg;
    address alice = makeAddr("alice");
    bytes32 constant S1 = keccak256("secret-1");

    function setUp() public {
        reg = new PQRecoveryRegistry();
        vm.warp(1_000_000);
        bytes32 r = reg.rotationHashOf(alice, S1);
        vm.prank(alice);
        reg.register(1, bytes32(uint256(1)), r);
    }

    function test_sameNextHashRejected() public {
        bytes32 r = reg.rotationHashOf(alice, S1);
        reg.seal(reg.sealOf(alice, 2, bytes32(uint256(2)), r, S1));
        vm.warp(block.timestamp + reg.ROTATION_DELAY());
        vm.expectRevert(PQRecoveryRegistry.BadInput.selector);
        reg.rotate(alice, 2, bytes32(uint256(2)), r, S1);
    }

    function test_zeroSecretRejected() public {
        address bob = makeAddr("bob");
        bytes32 r0 = reg.rotationHashOf(bob, 0);
        vm.prank(bob);
        reg.register(1, bytes32(uint256(1)), r0);
        reg.seal(reg.sealOf(bob, 2, bytes32(uint256(2)), bytes32(uint256(9)), 0));
        vm.warp(block.timestamp + reg.ROTATION_DELAY());
        vm.expectRevert(PQRecoveryRegistry.BadInput.selector);
        reg.rotate(bob, 2, bytes32(uint256(2)), bytes32(uint256(9)), 0);
    }

    function test_delayIsSevenDays() public view {
        assertEq(reg.ROTATION_DELAY(), 7 days);
    }
}

/// 7702 delegate that registers an attacker-chosen key whenever the EOA receives ETH.
contract HookDelegate {
    PQRecoveryRegistry public immutable reg;
    constructor(PQRecoveryRegistry r) { reg = r; }
    receive() external payable {
        reg.register(0x01, keccak256("attacker pk"), bytes32(0));
    }
}

/// An unrelated dapp the EOA calls: pays the caller (like a withdraw/claim).
contract Payer {
    function withdraw() external {
        (bool ok,) = msg.sender.call{value: 1}("");
        require(ok);
    }
    receive() external payable {}
}

contract PQRecoveryRegistryDelegationTest is Test {
    PQRecoveryRegistry reg;
    uint256 pk = 0xA11CE;
    address eoa;

    function setUp() public {
        vm.warp(1_000_000);
        reg = new PQRecoveryRegistry();
        eoa = vm.addr(pk);
    }

    function _sig(address acct, uint8 alg, bytes32 c, bytes32 r, uint256 dl) internal view returns (bytes memory) {
        bytes32 digest = keccak256(
            abi.encodePacked(
                "\x19\x01",
                reg.domainSeparator(),
                keccak256(abi.encode(reg.REGISTER_TYPEHASH(), acct, alg, c, r, dl))
            )
        );
        (uint8 v, bytes32 rr, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(rr, s, v);
    }

    /// F1 (fixed): a 7702 delegate running inside a tx the EOA sent can register, but never with keyAuthorized.
    /// Run with --evm-version prague.
    function test_7702DelegateInSelfSentTx_notKeyAuthorized() public {
        HookDelegate hook = new HookDelegate(reg);
        Payer payer = new Payer();
        vm.deal(address(payer), 1 ether);
        vm.signAndAttachDelegation(address(hook), pk);
        assertEq(eoa.code.length, 23);

        vm.prank(eoa, eoa);
        payer.withdraw();

        PQRecoveryRegistry.Entry memory e = reg.entryOf(eoa);
        assertEq(e.commitment, keccak256("attacker pk"));
        assertFalse(e.keyAuthorized, "delegate code must not earn keyAuthorized");
    }

    /// F1 (fixed): a plain EOA sending its own register still earns keyAuthorized; a delegated one signs instead.
    function test_plainEoaRegisterKeyAuthorized_delegatedSigns() public {
        vm.prank(eoa, eoa);
        reg.register(1, bytes32(uint256(0xA)), bytes32(0));
        assertTrue(reg.entryOf(eoa).keyAuthorized);

        uint256 pk2 = 0xB0B;
        address eoa2 = vm.addr(pk2);
        HookDelegate hook = new HookDelegate(reg);
        vm.signAndAttachDelegation(address(hook), pk2);
        vm.prank(eoa2, eoa2);
        reg.register(1, bytes32(uint256(0xA)), bytes32(0));
        assertFalse(reg.entryOf(eoa2).keyAuthorized);
    }

    /// F2 (fixed): the signature that WRITES an entry expires before that entry's earliest rotation, so it cannot be
    /// replayed as a contest. A signature made for an entry that already exists is not covered: see the tests below.
    function test_noReplayAfterRotation_atBoundary() public {
        bytes32 secret = keccak256("s");
        bytes32 rh = reg.rotationHashOf(eoa, secret);
        uint256 R = block.timestamp;

        uint256 dl = R + 7 days; // the old boundary is now refused
        bytes memory sig = _sig(eoa, 1, bytes32(uint256(0xA)), rh, dl);
        vm.expectRevert(PQRecoveryRegistry.BadDeadline.selector);
        reg.registerFor(eoa, 1, bytes32(uint256(0xA)), rh, dl, sig);

        dl = R + 7 days - 1;
        sig = _sig(eoa, 1, bytes32(uint256(0xA)), rh, dl);
        reg.registerFor(eoa, 1, bytes32(uint256(0xA)), rh, dl, sig);
        reg.seal(reg.sealOf(eoa, 2, bytes32(uint256(0xB)), bytes32(0), secret));

        vm.warp(R + 7 days - 1);
        vm.expectRevert(PQRecoveryRegistry.SealTooYoung.selector);
        reg.rotate(eoa, 2, bytes32(uint256(0xB)), bytes32(0), secret);

        vm.warp(R + 7 days);
        reg.rotate(eoa, 2, bytes32(uint256(0xB)), bytes32(0), secret);
        vm.prank(address(0xBAD));
        vm.expectRevert(PQRecoveryRegistry.BadDeadline.selector);
        reg.registerFor(eoa, 1, bytes32(uint256(0xA)), rh, dl, sig);
        assertEq(reg.entryOf(eoa).contestedAt, 0);
    }

    // The tests below pin down the edges that the ERC's "Wallets and delegates" rules close. They use a fixed
    // start time because via_ir re-reads block.timestamp after every vm.warp.
    uint256 constant T0 = 1_000_000;

    /// A signature made AFTER the entry exists (deadline under 7 days from the day it was made) can be submitted after
    /// a rotation, where it sets contestedAt with keyAuthorized = true from the owner's own key. It never changes the
    /// entry. A wallet that does not sign for an account that already has an entry never makes such a signature.
    function test_laterSignatureOutlivesRotation_onlyDisputes() public {
        bytes32 secret = keccak256("s");
        bytes32 rh = reg.rotationHashOf(eoa, secret);
        bytes32 cA = bytes32(uint256(0xA));
        bytes32 cB = bytes32(uint256(0xB));
        vm.prank(eoa, eoa);
        reg.register(1, cA, rh);
        reg.seal(reg.sealOf(eoa, 2, cB, bytes32(0), secret));
        vm.warp(T0 + 3 days);
        uint256 dl = T0 + 3 days + 6 days;
        bytes memory sig = _sig(eoa, 1, cA, rh, dl);
        vm.expectRevert(PQRecoveryRegistry.AlreadyRegistered.selector); // submitted now it is harmless
        reg.registerFor(eoa, 1, cA, rh, dl, sig);
        vm.warp(T0 + 7 days);
        reg.rotate(eoa, 2, cB, bytes32(0), secret);
        assertEq(reg.entryOf(eoa).contestedAt, 0);
        vm.warp(T0 + 8 days);
        vm.prank(address(0xBAD));
        reg.registerFor(eoa, 1, cA, rh, dl, sig);
        PQRecoveryRegistry.Entry memory e = reg.entryOf(eoa);
        assertEq(e.contestedAt, T0 + 8 days);
        assertEq(e.commitment, cB, "the entry itself is untouched");
        assertEq(e.alg, 2);
    }

    /// A signature with a 30-day deadline is refused the day it is made and valid once its deadline is under 7 days
    /// away, which can be after a rotation. A wallet that sets the deadline under 7 days after the latest block never
    /// makes one.
    function test_longDeadlineSignatureValidLater_onlyDisputes() public {
        bytes32 secret = keccak256("s");
        bytes32 rh = reg.rotationHashOf(eoa, secret);
        bytes32 cA = bytes32(uint256(0xA));
        bytes32 cB = bytes32(uint256(0xB));
        uint256 dl = T0 + 30 days;
        bytes memory sig = _sig(eoa, 1, cA, rh, dl);
        vm.expectRevert(PQRecoveryRegistry.BadDeadline.selector);
        reg.registerFor(eoa, 1, cA, rh, dl, sig);
        vm.prank(eoa, eoa);
        reg.register(1, bytes32(uint256(0xC)), rh);
        reg.seal(reg.sealOf(eoa, 2, cB, bytes32(0), secret));
        vm.warp(T0 + 7 days);
        reg.rotate(eoa, 2, cB, bytes32(0), secret);
        vm.warp(T0 + 25 days);
        vm.prank(address(0xBAD));
        reg.registerFor(eoa, 1, cA, rh, dl, sig);
        assertEq(reg.entryOf(eoa).contestedAt, T0 + 25 days);
        assertEq(reg.entryOf(eoa).commitment, cB);
    }

    /// A wallet that follows the ERC (no entry at the latest block, deadline under 7 days after it) makes a signature
    /// that is dead before ANY entry written after it can be rotated, whoever writes that entry and whenever.
    function test_walletRule_noSignatureOutlivesRotation() public {
        bytes32 secret = keccak256("s");
        bytes32 rh = reg.rotationHashOf(eoa, secret);
        bytes32 cB = bytes32(uint256(0xB));
        assertEq(reg.entryOf(eoa).registeredAt, 0);
        uint256 dl = T0 + 7 days - 1;
        bytes memory sig = _sig(eoa, 1, bytes32(uint256(0xA)), rh, dl);
        // someone else writes the first entry later (here, on day 3), and it is rotated as early as it can be
        vm.warp(T0 + 3 days);
        vm.prank(eoa, eoa);
        reg.register(1, bytes32(uint256(0xC)), rh);
        reg.seal(reg.sealOf(eoa, 2, cB, bytes32(0), secret));
        vm.warp(T0 + 3 days + 7 days);
        reg.rotate(eoa, 2, cB, bytes32(0), secret);
        vm.prank(address(0xBAD));
        vm.expectRevert(PQRecoveryRegistry.BadDeadline.selector);
        reg.registerFor(eoa, 1, bytes32(uint256(0xA)), rh, dl, sig);
        assertEq(reg.entryOf(eoa).contestedAt, 0);
    }

    /// A 7702 delegate that writes first leaves keyAuthorized = false; the owner's own-key registration is then only a
    /// dispute, and the owner's commitment is in the Contested event, not in state.
    /// Run with --evm-version prague.
    function test_delegateWritesFirst_ownerKeyOnlyContests() public {
        vm.etch(eoa, abi.encodePacked(hex"ef0100", address(0xD3)));
        vm.prank(eoa, eoa);
        reg.register(1, bytes32(uint256(0xDEAD)), bytes32(0));
        assertFalse(reg.entryOf(eoa).keyAuthorized);
        uint256 dl = block.timestamp + 1 hours;
        bytes memory sig = _sig(eoa, 1, bytes32(uint256(0xFEED)), bytes32(0), dl);
        vm.expectEmit(address(reg));
        emit PQRecoveryRegistry.Contested(eoa, 1, bytes32(uint256(0xFEED)), true);
        reg.registerFor(eoa, 1, bytes32(uint256(0xFEED)), bytes32(0), dl, sig);
        PQRecoveryRegistry.Entry memory e = reg.entryOf(eoa);
        assertEq(e.commitment, bytes32(uint256(0xDEAD)));
        assertFalse(e.keyAuthorized);
        assertTrue(e.contestedAt != 0);
    }

    /// F3: a conflicting signature can be replayed by anyone until its deadline: event spam, no state change.
    function test_contestReplaySpam_onlyEvents() public {
        vm.prank(eoa, eoa);
        reg.register(1, bytes32(uint256(0xA)), bytes32(0));
        uint256 dl = block.timestamp + 1 days;
        bytes memory sig = _sig(eoa, 1, bytes32(uint256(0xC)), bytes32(0), dl);
        reg.registerFor(eoa, 1, bytes32(uint256(0xC)), bytes32(0), dl, sig);
        uint64 first = reg.entryOf(eoa).contestedAt;
        bytes32 w = vm.load(address(reg), bytes32(uint256(keccak256(abi.encode(eoa, uint256(0)))) + 2));
        for (uint256 i; i < 20; ++i) {
            vm.warp(block.timestamp + 60);
            vm.expectEmit(address(reg));
            emit PQRecoveryRegistry.Contested(eoa, 1, bytes32(uint256(0xC)), true);
            reg.registerFor(eoa, 1, bytes32(uint256(0xC)), bytes32(0), dl, sig);
        }
        assertEq(reg.entryOf(eoa).contestedAt, first);
        assertEq(vm.load(address(reg), bytes32(uint256(keccak256(abi.encode(eoa, uint256(0)))) + 2)), w);
    }

    /// P1/P2 fuzz: any sequence of second registrations never changes anything but contestedAt, set once.
    function testFuzz_contestsNeverMoveEntry(bytes32[4] memory cs, uint8[4] memory algs, uint32[4] memory dts) public {
        vm.prank(eoa, eoa);
        reg.register(1, bytes32(uint256(0xA)), keccak256("r"));
        PQRecoveryRegistry.Entry memory before = reg.entryOf(eoa);
        uint64 firstContest;
        for (uint256 i; i < 4; ++i) {
            vm.warp(block.timestamp + 1 + dts[i]);
            bool same = cs[i] == bytes32(uint256(0xA)) && algs[i] == 1;
            vm.prank(eoa, address(uint160(i))); // also through code (origin != sender)
            try reg.register(algs[i], cs[i], keccak256(abi.encode(i))) {
                assertTrue(!same && algs[i] != 0 && cs[i] != 0);
                if (firstContest == 0) firstContest = uint64(block.timestamp);
            } catch {}
            PQRecoveryRegistry.Entry memory a = reg.entryOf(eoa);
            assertEq(a.commitment, before.commitment);
            assertEq(a.rotationHash, before.rotationHash);
            assertEq(a.registeredAt, before.registeredAt);
            assertEq(a.updatedAt, before.updatedAt);
            assertEq(a.nonce, before.nonce);
            assertEq(a.alg, before.alg);
            assertEq(a.keyAuthorized, before.keyAuthorized);
            assertEq(a.contestedAt, firstContest);
        }
    }

    /// P5 with every field at its max width.
    function test_layoutMaxWidths() public {
        bytes32 secret = keccak256("s");
        vm.warp(type(uint64).max - 30 days);
        bytes32 rh0 = reg.rotationHashOf(eoa, secret);
        vm.prank(eoa, eoa);
        reg.register(0xff, bytes32(uint256(1)), rh0);
        reg.seal(reg.sealOf(eoa, 0xfe, bytes32(uint256(2)), bytes32(0), secret));
        bytes32 sh = reg.sealOf(eoa, 0xfe, bytes32(uint256(2)), bytes32(0), secret);
        vm.warp(block.timestamp + 7 days);
        vm.prank(eoa, address(1));
        reg.register(0x01, bytes32(uint256(3)), 0); // contest
        reg.rotate(eoa, 0xfe, bytes32(uint256(2)), bytes32(0), secret);
        uint256 base = uint256(keccak256(abi.encode(eoa, uint256(0))));
        uint256 w = uint256(vm.load(address(reg), bytes32(base + 2)));
        PQRecoveryRegistry.Entry memory e = reg.entryOf(eoa);
        assertEq(vm.load(address(reg), bytes32(base)), e.commitment);
        assertEq(uint64(w), e.registeredAt);
        assertEq(uint64(w >> 64), e.updatedAt);
        assertEq(uint32(w >> 128), 1);
        assertEq(uint8(w >> 160), 0xfe);
        assertEq(uint8(w >> 168), 1);
        assertEq(uint64(w >> 176), e.contestedAt);
        assertEq(w >> 240, 0);
        assertEq(uint256(vm.load(address(reg), keccak256(abi.encode(sh, uint256(1))))), reg.sealedAt(sh));
        bytes32 spentKey = keccak256(abi.encode(reg.rotationHashOf(eoa, secret), uint256(2)));
        assertEq(uint256(vm.load(address(reg), spentKey)), 1);
    }
}

/// The values in the Test Cases section of the ERC, checked against this contract at the registry address on chain 1.
contract PQRecoveryRegistryTestCasesTest is Test {
    address constant REGISTRY = 0x0000000000002128fD14004c9f5EA831e93f2022;
    address constant ONE = address(1);
    address constant SIGNER = 0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266;
    PQRecoveryRegistry reg;

    function setUp() public {
        vm.chainId(1);
        deployCodeTo("PQRecoveryRegistry.sol:PQRecoveryRegistry", REGISTRY);
        reg = PQRecoveryRegistry(REGISTRY);
    }

    function test_testCases_hashes() public view {
        assertEq(reg.ROTATION_TAG(), 0x5b9acc0dcd36a62b367ebaad5855bca5dce6feecca208aaa41d631d79ccdd0ef);
        assertEq(reg.SEAL_TAG(), 0xceab92070aa4aa79d2d6cd2b5a28e03c653dd3a4f8ab777f40f64e590ed5832d);
        bytes32 c = reg.commitmentOf(0x01, hex"aabbccdd");
        assertEq(c, 0xb22c9c1b6aa397011057df77b9353dcf86a8f3ea68a1c71e5070ed941a08fdcf);
        bytes32 s = bytes32(uint256(0x1111111111111111111111111111111111111111111111111111111111111111));
        bytes32 n = bytes32(uint256(0x2222222222222222222222222222222222222222222222222222222222222222));
        assertEq(reg.rotationHashOf(ONE, s), 0xbba4c63cd84a5354ae49b8b8d6e18ba1e41da24df60005bbb1bfa88eeb6f9c79);
        assertEq(reg.sealOf(ONE, 0x02, c, n, s), 0x4ec1740b4c43a1b041681baafd88e84a7f5fefb324570951eca4e212e2241395);
    }

    function test_testCases_eip712() public {
        bytes32 c = bytes32(uint256(1));
        bytes32 r = bytes32(uint256(2));
        uint256 deadline = 2000000000;
        assertEq(reg.REGISTER_TYPEHASH(), 0x0b251b8887f01cc6746b8f5a50915a84f5cb395b598df16dc5daff7fdaed7da5);
        bytes32 structHash = keccak256(abi.encode(reg.REGISTER_TYPEHASH(), SIGNER, uint8(1), c, r, deadline));
        assertEq(structHash, 0x4b253fb8aac44c79955fafdf033cd27065cbd02cd866efc1d7f7c1a9a9934959);
        assertEq(reg.domainSeparator(), 0x18c84868eac47095eada2832323122d01a7103495ccd2e6c63e790efdb9a3a79);
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", reg.domainSeparator(), structHash));
        assertEq(digest, 0xff5bb7601a3a9bc72f1b9e2878d609c56c14c344d0ea19757a328c5312c75aa5);
        (uint8 v, bytes32 sr, bytes32 ss) = vm.sign(0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80, digest);
        bytes memory sig = abi.encodePacked(sr, ss, v);
        assertEq(sig, hex"c52f4dbd4ac91bb1fdfeb2c8e67c4a00e4878fe2b598e28370a4524ebd0c61d415bfd0024f1cf43775d0b598b710daa2c5af753b201d12bb4d8941581650de061c");
        // The signature is accepted while the deadline is less than MAX_SIGNATURE_LIFETIME away.
        vm.warp(deadline - reg.MAX_SIGNATURE_LIFETIME() + 1);
        reg.registerFor(SIGNER, 1, c, r, deadline, sig);
        PQRecoveryRegistry.Entry memory e = reg.entryOf(SIGNER);
        assertEq(e.commitment, c);
        assertTrue(e.keyAuthorized);
    }

    function test_testCases_seed() public view {
        bytes32 E = 0x68a79eaca2324873eacc50cb9c6eca8cc68ea5d936f98787c60c7ebc74e6ce7c;
        bytes32 seed = keccak256(abi.encode(keccak256("PQRecoveryRegistry/ml-dsa-44/v1"), E, SIGNER));
        assertEq(seed, 0x19da5e0c82c56f078bec4692824571e5aff83851a5b6d4b32485bfebcb55de04);
        bytes memory pk = _pk();
        assertEq(pk.length, 1312);
        assertEq(sha256(pk), 0x684431a8574eedb0808095a1783caa1c44a6b4db41aa466a55a3ac43302995a8);
        assertEq(reg.commitmentOf(0xD1, pk), 0xc251c642014d96a4e928a3df1daa6fe84bb3809946e8356133303f16876a270e);
        bytes32 s0 = _secret(E, 0);
        assertEq(s0, 0x65dc925a47735651a83ecad741612d4dee4988489c8588047191bc695fcd4558);
        assertEq(reg.rotationHashOf(SIGNER, s0), 0x2806ebe5525632616a296ea98737df76ed1e1a0bdcef0b3fa71fb6b7d49a3c4e);
    }

    /// The first rotation from the seed: register, a dispute, seal, wait, rotate, then read the layout from state.
    function test_testCases_firstRotationAndLayout() public {
        bytes32 E = 0x68a79eaca2324873eacc50cb9c6eca8cc68ea5d936f98787c60c7ebc74e6ce7c;
        bytes32 c = 0xc251c642014d96a4e928a3df1daa6fe84bb3809946e8356133303f16876a270e;
        bytes32 s0 = _secret(E, 0);
        bytes32 s1 = _secret(E, 1);
        assertEq(s1, 0xd2419c480265eed7cf8881ee8500424306610bf8a16c89d7eb6d139618a78c17);
        bytes32 r0 = reg.rotationHashOf(SIGNER, s0);
        bytes32 r1 = reg.rotationHashOf(SIGNER, s1);
        assertEq(r1, 0xaa1bafdcf09d7703700861da6ea4cffa2cb4ad235e4770a66689e41752201dd0);

        vm.warp(1800000000);
        vm.prank(SIGNER, SIGNER);
        reg.register(0xD1, c, r0);
        vm.warp(1800000100);
        vm.prank(SIGNER, SIGNER);
        reg.register(0xD1, bytes32(uint256(0xbad)), r0);

        bytes32 sh = reg.sealOf(SIGNER, 0xD1, c, r1, s0);
        assertEq(sh, 0x037de2eb6fb397f4b40cedf7b37a59531632bbf10416e21492b852a02bde0fcb);
        reg.seal(sh);
        vm.warp(1800000100 + reg.ROTATION_DELAY());
        reg.rotate(SIGNER, 0xD1, c, r1, s0);

        bytes32 base = keccak256(abi.encode(SIGNER, uint256(0)));
        assertEq(base, 0x723077b8a1b173adc35e5f0e7e3662fd1208212cb629f9c128551ea7168da722);
        assertEq(vm.load(REGISTRY, base), c);
        assertEq(vm.load(REGISTRY, bytes32(uint256(base) + 1)), r1);
        assertEq(vm.load(REGISTRY, bytes32(uint256(base) + 2)), 0x0000000000006b49d26401d100000001000000006b530ce4000000006b49d200);
        bytes32 sealSlot = keccak256(abi.encode(sh, uint256(1)));
        assertEq(sealSlot, 0xaf830b9c01b2a3f0aa6b5b71d80350047c5b29a0aeca999bfbcc13ddb4191260);
        assertEq(uint256(vm.load(REGISTRY, sealSlot)), 1800000100);
        bytes32 spentSlot = keccak256(abi.encode(r0, uint256(2)));
        assertEq(spentSlot, 0xc4bc7b907e7ed6855a49b369134a4b597df24d1b9f1bd2fbac03f8cdfab7f8ab);
        assertEq(uint256(vm.load(REGISTRY, spentSlot)), 1);
    }

    function _secret(bytes32 E, uint256 nonce) internal pure returns (bytes32) {
        return keccak256(abi.encode(keccak256("PQRecoveryRegistry/secret/v1"), E, uint256(1), SIGNER, nonce));
    }

    function _pk() internal pure returns (bytes memory) {
        return
        hex"7e010d59ae9ff260600c293c9aa466167feed135baef8921d8e373aa84d12f10fa13dd6ad44b510c3be3d42f5bd3043d"
        hex"5e4868f64bbf08708bcb28871dc737bc46a1fc84e11c1744ee06ab09913d808a8cdc911fdd4551b3df02224e0b63ad31"
        hex"36757f215f49c7bf1fc8e35db200ec3ecd9b1587b9d71c1533f06e5d00e4b3c9684cd0f7ed1f22f401e7b60466808143"
        hex"5cc6b47c5f7237797ea58066a70b97ddb1f596092ce8c6e14a568e4646ebb5694e7d11982b99304f4c53c350eeb22510"
        hex"3021cadf102e75fc45043cc3dca6e4b48e7f4d6d558f17a907381efa73b0308cfa6e1cc8492bedecbfccf87ac64430ec"
        hex"388ca1995f802cfeabad3995576115d0fc489091a704c1f822f60362adef1cf00c41de79d876a82dd509ce0727caedc6"
        hex"685399d6fb0e04894b63fdbe762f7681863d62600b10111a04645ed66719873217132741669f2c0f3bd189eeb24d83f3"
        hex"1da167a9ffa2e816ac4c29c7a30562ca569f9452c4e1dc9177cbe4cee82f8fa657b1143463e2efac8d52f00dbca16fbf"
        hex"20f42cda2220e61a8a9e91d29d4325aa6c22bf5f27b25a2fe90f0e09acc0f6d19c58e53e7800fac79202ea6e9e03a6ae"
        hex"6d03272049f1241cd27d5ada790998f3781efcfa1b17278325624d65d123e386a843aba5094c4fd4c869f55c46081382"
        hex"1765c3c9f240f5a66abbe5d96873e490a34e67e2115fe367f97e500eb611147ebdb50af5ef098276cb47a1a30d39ea55"
        hex"1cb60b5aaf17c6d4db815e9812e2b9cb06e2924e8d06b7d031556130d8150ea81ff0d0ffa3e5001f1ec0f75bbb317444"
        hex"0be4ff8e702543804347c4ec7ee7044ccae879495d4d34d39c3d2f3d302e5ecf4f19ed6374227b05f83ddcccc94cb93b"
        hex"ae80ea994b7eda3183d7c96f9b5411183ee1e6408e1ddb1553e27e9f240c0ba380c40502c58387da6e1d559157a41c6e"
        hex"e542009eaf224b7c824cf8b566a6b4b158100c9bf0b98d327c50bace3b120a5f56a659fb9913365298a38ab8e0d531ca"
        hex"901fac1dd9c9228e62b3363506042ce6fcb6ea934908b157f88242f423a4c62c8725b66f2882455d2bf14a18c6a89f67"
        hex"a409f08e0a3af1c47bde1fdb923de840dee81ad62f451c83d66587731e445bf4be37c75aaafc00891c7035676bba2c9f"
        hex"fc413e70de3ead68edf66211c528a75db2d66e3581630b1d07947ea9c7025242b715e789ccc71119bbbd2d2e5fcac054"
        hex"a840fa8b17b04a20899c280c97a3bae3f9c8abd9546f58996645cd0f825ffed500afe4dac0d275b6656dac061ba53c84"
        hex"9606a7680ea9ba67dc0259f78228ae8d983b3551c902a97f0fa81c3eaff7bf236eb515dab737678cb62b7b59db2f21c3"
        hex"3cfc3720f6ada4a182354d616d1f8774b25e5cf46a4f280dc1fb4c40424f5055379da9e40478244d8aa379b85aa5f867"
        hex"9332c59e1ffb0ef6efe3dbc239bbc0f4b6e8fe177f46a840a10eb5654a499c8bbb1ce6c38771330de3e77c8ee776ddfc"
        hex"3baaa8c41fbfaa37960b6b6f520e0b1b03173c5395ca55a9d9f4c341b90a6d65bac6a2c14daf5bebf34e5c2f827984ba"
        hex"329ea06b5d1cb6faacc33d5f465382f7fd68d5abbfd75b690de086622866dc9eba2351589944f92c552998a182241f85"
        hex"77027e55ccc4ff4d42e25c677bf18451ebe1ab0750110e6c5fb9e5ef9b4485ddcc65ab0274db9d1fbc4122f1a054c67e"
        hex"cf36fe69a737835c0c461799eeb7f1e7edb274cfd3bfbe2c4b632255eb2968a0af9b38431c64644011ab9ad888ea7703"
        hex"b4403ae9803395bcd0b938bca05dcfb299305ec9551b36098adc00dd40769363fc4b20b4a71521a2fd2ae704f9c2ebd0"
        hex"1a0f019cb75ec16c4831107e16300720";
    }
}
