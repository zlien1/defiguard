// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

/**
 * 故意包含多种资产转移风险的示例合约（课程演示用）
 */
contract VulnerableBank {
    mapping(address => uint256) public balances;
    address public owner;

    constructor() {
        owner = msg.sender;
    }

    function deposit() public payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw(uint256 amount) public {
        require(balances[msg.sender] >= amount, "insufficient");
        (bool ok, ) = msg.sender.call.value(amount)("");
        require(ok, "transfer failed");
        balances[msg.sender] -= amount;
    }

    function emergencyWithdraw() public {
        uint256 amount = address(this).balance;
        payable(msg.sender).transfer(amount);
    }

    function sendReward(address to, uint256 amount) public {
        to.transfer(amount);
    }

    function delegateOps(address target, bytes memory data) public {
        target.delegatecall(data);
    }
}
