// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import "@openzeppelin/contracts/security/ReentrancyGuard.sol";
import "@openzeppelin/contracts/utils/Strings.sol";

/**
 * @title VotingSystem
 * @dev Secure electronic voting smart contract for real elections
 * @notice This contract implements a secure voting system with multiple elections,
 *         identity verification, and comprehensive security protections
 */
contract VotingSystem is ReentrancyGuard {
    using Strings for uint256;

    // ============ STRUCTS ============

    /**
     * @dev Represents an election with all its properties
     */
    struct Election {
        uint id;
        string title;
        string description;
        address creator;
        uint startTime;
        uint endTime;
        State state;
        uint candidatesCount;
    }

    /**
     * @dev Represents a candidate in an election
     */
    struct Candidate {
        string name;
        uint voteCount;
    }

    /**
     * @dev Election state machine
     */
    enum State {
        Created,    // Election created, can add candidates
        Active,     // Voting is open
        Ended       // Voting closed, results finalized
    }

    // ============ CONSTANTS ============

    /// @dev Official website URL
    string public constant OFFICIAL_WEBSITE = "https://voting.gov.ua";
    
    /// @dev Maximum number of candidates per election
    uint public constant MAX_CANDIDATES = 100;
    
    /// @dev Maximum election duration in days
    uint public constant MAX_ELECTION_DURATION_DAYS = 30;
    
    /// @dev Maximum election duration in minutes
    uint public constant MAX_ELECTION_DURATION_MINUTES = MAX_ELECTION_DURATION_DAYS * 24 * 60;
    
    /// @dev Minimum election duration in minutes
    uint public constant MIN_ELECTION_DURATION_MINUTES = 1;
    
    /// @dev Maximum title length
    uint public constant MAX_TITLE_LENGTH = 200;
    
    /// @dev Maximum description length
    uint public constant MAX_DESCRIPTION_LENGTH = 1000;
    
    /// @dev Maximum candidate name length
    uint public constant MAX_CANDIDATE_NAME_LENGTH = 100;

    // ============ STATE VARIABLES ============

    /// @dev Counter for elections
    uint public electionCount;

    /// @dev Mapping from election ID to Election struct
    mapping(uint => Election) public elections;

    /// @dev Mapping from election ID to candidate index to Candidate struct
    mapping(uint => mapping(uint => Candidate)) public candidates;

    /// @dev Mapping from voter address to registration status
    mapping(address => bool) public registeredVoters;

    /// @dev Mapping from identity hash to usage status (prevents Sybil attacks)
    mapping(bytes32 => bool) public identityUsed;

    /// @dev Mapping from election ID to voter address to voting status
    mapping(uint => mapping(address => bool)) public hasVoted;

    /// @dev Mapping from election ID to voter address to candidate index choice
    mapping(uint => mapping(address => uint)) public voterChoice;

    /// @dev Admin address (contract creator)
    address public admin;

    /// @dev Official authority addresses
    address public immutable OFFICIAL_AUTHORITY_1; // CEC
    address public immutable OFFICIAL_AUTHORITY_2; // Ministry of Digital
    address public immutable OFFICIAL_AUTHORITY_3; // National Bank

    /// @dev Mapping from authority address to approval status
    mapping(address => bool) public officialApprovals;

    // ============ EVENTS ============

    /**
     * @dev Emitted when a new election is created
     * @param electionId ID of the created election
     * @param title Election title
     * @param creator Address of the election creator
     */
    event ElectionCreated(
        uint indexed electionId,
        string title,
        address indexed creator
    );

    /**
     * @dev Emitted when a candidate is added to an election
     * @param electionId ID of the election
     * @param candidateIndex Index of the candidate
     * @param name Name of the candidate
     */
    event CandidateAdded(
        uint indexed electionId,
        uint candidateIndex,
        string name
    );

    /**
     * @dev Emitted when a voter is registered
     * @param voter Address of the registered voter
     * @param identityHash Hash of the voter's identity
     */
    event VoterRegistered(
        address indexed voter,
        bytes32 identityHash
    );

    /**
     * @dev Emitted when an election is started
     * @param electionId ID of the election
     * @param startTime Start timestamp
     * @param endTime End timestamp
     */
    event ElectionStarted(
        uint indexed electionId,
        uint startTime,
        uint endTime
    );

    /**
     * @dev Emitted when a vote is cast
     * @param electionId ID of the election
     * @param voter Address of the voter
     * @param candidateIndex Index of the candidate voted for
     */
    event Voted(
        uint indexed electionId,
        address indexed voter,
        uint candidateIndex
    );

    /**
     * @dev Emitted when an election is ended
     * @param electionId ID of the election
     * @param endTime End timestamp
     */
    event ElectionEnded(
        uint indexed electionId,
        uint endTime
    );

    /**
     * @dev Emitted when an official authority approves the contract
     * @param authority Address of the approving authority
     */
    event OfficialApprovalReceived(
        address indexed authority
    );

    // ============ MODIFIERS ============

    /**
     * @dev Restricts function to admin only
     */
    modifier onlyAdmin() {
        require(msg.sender == admin, "Only admin can call this");
        _;
    }

    /**
     * @dev Restricts function to registered voters only
     */
    modifier onlyRegisteredVoter() {
        require(registeredVoters[msg.sender], "Not a registered voter");
        _;
    }

    /**
     * @dev Validates that election exists
     * @param _electionId ID of the election to check
     */
    modifier electionExists(uint _electionId) {
        require(_electionId < electionCount, "Election does not exist");
        _;
    }

    /**
     * @dev Validates that election is in specific state
     * @param _electionId ID of the election
     * @param _state Required state
     */
    modifier inState(uint _electionId, State _state) {
        require(elections[_electionId].state == _state, "Invalid election state");
        _;
    }

    // ============ CONSTRUCTOR ============

    /**
     * @dev Initialize contract with admin and official authorities
     * @param _authority1 Address of first official authority (CEC)
     * @param _authority2 Address of second official authority (Ministry of Digital)
     * @param _authority3 Address of third official authority (National Bank)
     */
    constructor(
        address _authority1,
        address _authority2,
        address _authority3
    ) {
        require(_authority1 != address(0), "Authority 1 cannot be zero address");
        require(_authority2 != address(0), "Authority 2 cannot be zero address");
        require(_authority3 != address(0), "Authority 3 cannot be zero address");
        require(_authority1 != _authority2 && _authority1 != _authority3 && _authority2 != _authority3, 
                "Authorities must be unique");

        admin = msg.sender;
        OFFICIAL_AUTHORITY_1 = _authority1;
        OFFICIAL_AUTHORITY_2 = _authority2;
        OFFICIAL_AUTHORITY_3 = _authority3;
    }

    // ============ ADMIN FUNCTIONS ============

    /**
     * @dev Create new election
     * @param _title Election title (1-200 characters)
     * @param _description Election description (1-1000 characters)
     * @return electionId ID of created election
     */
    function createElection(
        string memory _title,
        string memory _description
    ) 
        public 
        onlyAdmin 
        returns (uint electionId)
    {
        require(bytes(_title).length > 0, "Title cannot be empty");
        require(bytes(_title).length <= MAX_TITLE_LENGTH, "Title too long");
        require(bytes(_description).length > 0, "Description cannot be empty");
        require(bytes(_description).length <= MAX_DESCRIPTION_LENGTH, "Description too long");

        electionId = electionCount;
        electionCount++;

        elections[electionId] = Election({
            id: electionId,
            title: _title,
            description: _description,
            creator: msg.sender,
            startTime: 0,
            endTime: 0,
            state: State.Created,
            candidatesCount: 0
        });

        emit ElectionCreated(electionId, _title, msg.sender);
    }

    /**
     * @dev Add candidate to election
     * @param _electionId Election ID
     * @param _name Candidate name (1-100 characters)
     */
    function addCandidate(
        uint _electionId,
        string memory _name
    ) 
        public 
        onlyAdmin 
        electionExists(_electionId)
        inState(_electionId, State.Created)
    {
        require(bytes(_name).length > 0, "Candidate name cannot be empty");
        require(bytes(_name).length <= MAX_CANDIDATE_NAME_LENGTH, "Candidate name too long");
        require(
            elections[_electionId].candidatesCount < MAX_CANDIDATES,
            "Maximum candidates reached"
        );

        uint candidateIndex = elections[_electionId].candidatesCount;
        candidates[_electionId][candidateIndex] = Candidate({
            name: _name,
            voteCount: 0
        });

        elections[_electionId].candidatesCount++;

        emit CandidateAdded(_electionId, candidateIndex, _name);
    }

    /**
     * @dev Register voter with identity verification
     * @param _voter Voter's Ethereum address
     * @param _identityHash Hash of voter's identity (passport hash)
     */
    function registerVoter(
        address _voter,
        bytes32 _identityHash
    ) 
        public 
        onlyAdmin
    {
        require(_voter != address(0), "Voter address cannot be zero");
        require(!registeredVoters[_voter], "Voter already registered");
        require(!identityUsed[_identityHash], "Identity already used");

        registeredVoters[_voter] = true;
        identityUsed[_identityHash] = true;

        emit VoterRegistered(_voter, _identityHash);
    }

    /**
     * @dev Start election with specified duration
     * @param _electionId Election ID
     * @param _durationInMinutes Duration in minutes (1 minute to 30 days)
     */
    function startElection(
        uint _electionId,
        uint _durationInMinutes
    ) 
        public 
        onlyAdmin 
        electionExists(_electionId)
        inState(_electionId, State.Created)
    {
        require(
            _durationInMinutes >= MIN_ELECTION_DURATION_MINUTES,
            "Duration too short"
        );
        require(
            _durationInMinutes <= MAX_ELECTION_DURATION_MINUTES,
            "Duration too long"
        );
        require(
            elections[_electionId].candidatesCount >= 2,
            "At least 2 candidates required"
        );

        uint startTime = block.timestamp;
        uint endTime = startTime + (_durationInMinutes * 1 minutes);

        elections[_electionId].startTime = startTime;
        elections[_electionId].endTime = endTime;
        elections[_electionId].state = State.Active;

        emit ElectionStarted(_electionId, startTime, endTime);
    }

    /**
     * @dev End election manually
     * @param _electionId Election ID
     */
    function endElection(
        uint _electionId
    ) 
        public 
        onlyAdmin 
        electionExists(_electionId)
        inState(_electionId, State.Active)
    {
        elections[_electionId].state = State.Ended;
        elections[_electionId].endTime = block.timestamp;

        emit ElectionEnded(_electionId, block.timestamp);
    }

    // ============ VOTER FUNCTIONS ============

    /**
     * @dev Vote for a candidate
     * @param _electionId Election ID
     * @param _candidateIndex Candidate index (0, 1, 2, ...)
     */
    function vote(
        uint _electionId,
        uint _candidateIndex
    ) 
        public 
        nonReentrant
        onlyRegisteredVoter
        electionExists(_electionId)
        inState(_electionId, State.Active)
    {
        Election storage election = elections[_electionId];
        
        // Check time constraints
        require(block.timestamp >= election.startTime, "Election has not started");
        require(block.timestamp <= election.endTime, "Election has ended");

        // Auto-end election if time expired
        if (block.timestamp > election.endTime) {
            election.state = State.Ended;
            emit ElectionEnded(_electionId, block.timestamp);
            revert("Election has ended");
        }

        // Check if voter has already voted
        require(!hasVoted[_electionId][msg.sender], "Already voted");

        // Validate candidate index
        require(
            _candidateIndex < election.candidatesCount,
            "Invalid candidate index"
        );

        // Record vote (Checks-Effects-Interactions pattern)
        hasVoted[_electionId][msg.sender] = true;
        voterChoice[_electionId][msg.sender] = _candidateIndex;
        candidates[_electionId][_candidateIndex].voteCount++;

        emit Voted(_electionId, msg.sender, _candidateIndex);
    }

    // ============ VIEW FUNCTIONS ============

    /**
     * @dev Get election details
     * @param _electionId Election ID
     * @return id Election ID
     * @return title Election title
     * @return description Election description
     * @return creator Election creator address
     * @return startTime Start timestamp
     * @return endTime End timestamp
     * @return state Current state
     * @return candidatesCount Number of candidates
     */
    function getElectionDetails(
        uint _electionId
    ) 
        public 
        view 
        electionExists(_electionId)
        returns (
            uint id,
            string memory title,
            string memory description,
            address creator,
            uint startTime,
            uint endTime,
            State state,
            uint candidatesCount
        )
    {
        Election storage election = elections[_electionId];
        return (
            election.id,
            election.title,
            election.description,
            election.creator,
            election.startTime,
            election.endTime,
            election.state,
            election.candidatesCount
        );
    }

    /**
     * @dev Get all candidates for election
     * @param _electionId Election ID
     * @return names Array of candidate names
     * @return votes Array of vote counts
     */
    function getCandidates(
        uint _electionId
    ) 
        public 
        view 
        electionExists(_electionId)
        returns (string[] memory names, uint[] memory votes)
    {
        uint count = elections[_electionId].candidatesCount;
        names = new string[](count);
        votes = new uint[](count);

        for (uint i = 0; i < count; i++) {
            names[i] = candidates[_electionId][i].name;
            votes[i] = candidates[_electionId][i].voteCount;
        }

        return (names, votes);
    }

    /**
     * @dev Get election results (only for ended elections)
     * @param _electionId Election ID
     * @return names Array of candidate names
     * @return votes Array of vote counts
     */
    function getResults(
        uint _electionId
    ) 
        public 
        view 
        electionExists(_electionId)
        returns (string[] memory names, uint[] memory votes)
    {
        require(
            elections[_electionId].state == State.Ended,
            "Election must be ended to view results"
        );

        return getCandidates(_electionId);
    }

    /**
     * @dev Get winner of election
     * @param _electionId Election ID
     * @return winnerName Name of winner
     * @return winnerVotes Number of votes
     */
    function getWinner(
        uint _electionId
    ) 
        public 
        view 
        electionExists(_electionId)
        returns (string memory winnerName, uint winnerVotes)
    {
        require(
            elections[_electionId].state == State.Ended,
            "Election must be ended to determine winner"
        );

        uint count = elections[_electionId].candidatesCount;
        require(count > 0, "No candidates in election");

        uint maxVotes = 0;
        uint winnerIndex = 0;
        bool hasTie = false;

        // Find candidate with most votes
        for (uint i = 0; i < count; i++) {
            uint voteCount = candidates[_electionId][i].voteCount;
            if (voteCount > maxVotes) {
                maxVotes = voteCount;
                winnerIndex = i;
                hasTie = false;
            } else if (voteCount == maxVotes && maxVotes > 0) {
                hasTie = true;
            }
        }

        require(!hasTie, "Election resulted in a tie");
        require(maxVotes > 0, "No votes cast");

        return (candidates[_electionId][winnerIndex].name, maxVotes);
    }

    /**
     * @dev Check if address has voted in election
     * @param _electionId Election ID
     * @param _voter Voter address
     * @return True if voted
     */
    function hasVotedInElection(
        uint _electionId,
        address _voter
    ) 
        public 
        view 
        electionExists(_electionId)
        returns (bool)
    {
        return hasVoted[_electionId][_voter];
    }

    // ============ VERIFICATION FUNCTIONS ============

    /**
     * @dev Approve contract as official (for authorities only)
     */
    function approveAsOfficial() public {
        require(
            msg.sender == OFFICIAL_AUTHORITY_1 ||
            msg.sender == OFFICIAL_AUTHORITY_2 ||
            msg.sender == OFFICIAL_AUTHORITY_3,
            "Only official authorities can approve"
        );
        require(
            !officialApprovals[msg.sender],
            "Already approved by this authority"
        );

        officialApprovals[msg.sender] = true;
        emit OfficialApprovalReceived(msg.sender);
    }

    /**
     * @dev Check if contract is officially approved
     * @return True if approved by all authorities
     */
    function isOfficialContract() public view returns (bool) {
        return officialApprovals[OFFICIAL_AUTHORITY_1] &&
               officialApprovals[OFFICIAL_AUTHORITY_2] &&
               officialApprovals[OFFICIAL_AUTHORITY_3];
    }
}

