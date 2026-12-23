// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Script, console2} from "forge-std/Script.sol";
import {QuovFactory} from "../src/QuovFactory.sol";

contract DeployQuovPQ is Script {
    function run() external {
        uint256 deployerKey = vm.envUint("PRIVATE_KEY");
        vm.startBroadcast(deployerKey);

        QuovFactory factory = new QuovFactory();

        vm.stopBroadcast();

        console2.log("==================================================");
        console2.log("Quov Post-Quantum Smart Account on QMS Testnet");
        console2.log("QuovFactory:               ", address(factory));
        console2.log("EIP-7702 Implementation:   ", factory.implementation());
        console2.log("==================================================");
    }
}
