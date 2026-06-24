// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract SafeVault {
    mapping(address => uint256) private balances;
    address private owner;

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    constructor() {
        owner = msg.sender;
    }

    function deposit() public payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw(uint256 amount) public {
        require(balances[msg.sender] >= amount, "insufficient");
        balances[msg.sender] -= amount;
        (bool ok, ) = msg.sender.call.value(amount)("");
        require(ok, "failed");
    }

    function ownerWithdraw(uint256 amount) public onlyOwner {
        require(amount <= address(this).balance, "too much");
        (bool ok, ) = owner.call.value(amount)("");
        require(ok, "failed");
    }
}
