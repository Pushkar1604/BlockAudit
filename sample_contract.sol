pragma solidity ^0.8.0;

// This is a vulnerable contract for testing the auditor
contract VulnerableBank {
    mapping(address => uint) public balances;
    address public owner;
    
    constructor() {
        owner = msg.sender;
    }
    
    function deposit() public payable {
        balances[msg.sender] += msg.value;
    }
    
    // VULNERABLE: Reentrancy attack possible
    function withdraw(uint amount) public {
        require(balances[msg.sender] >= amount);
        (bool success, ) = msg.sender.call{value: amount}("");
        require(success);
        balances[msg.sender] -= amount; // State change after external call
    }
    
    // VULNERABLE: No access control
    function withdrawAll() public {
        uint balance = balances[msg.sender];
        balances[msg.sender] = 0;
        payable(msg.sender).transfer(balance);
    }
    
    // VULNERABLE: Integer overflow possible
    function transfer(address to, uint amount) public {
        require(balances[msg.sender] >= amount);
        balances[msg.sender] -= amount;
        balances[to] += amount; // Possible overflow
    }
    
    function getBalance() public view returns (uint) {
        return address(this).balance;
    }
}