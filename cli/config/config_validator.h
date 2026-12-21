/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 me-invents
 */

/**
 * @file config_validator.h
 * @brief Configuration validation (after parsing)
 */

#pragma once

#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <vector>


/**
 * @enum RawEntryType
 * @brief Entry type after parsing
 */
enum class RawType
{
    RawUnknown,  /**< Unknown entry */
    RawSection,  /**< Section entry */
    RawKeyValue, /**< Key-value entry (key-value pair) */
};

/**
 * @enum SectionType
 * @brief Section type of the entry
 */
enum class SectionType
{
    UnknownSection,   /**< Entry without a section (or whithin an error section) */
    AdapterSection, /**< Adapter section entry */
    PeerSection,      /**< Peer section entry */
};

/**
 * @struct RawEntry
 * @brief The result of the first analysis of a single configuration line
 */
struct RawEntry
{
    size_t lineNum;          /**< Line number in the configuration file */
    SectionType sectionType; /**< Section type to which belongs the entry */
    std::string key;         /**< Parameter key (if present) */
    std::string value;       /**< Parameter value (if present) */
    RawType rawType;         /**< Type of the entry */
};

/**
 * @struct Adapter
 * @brief Describes a single configuration section of adapter and all its parameters
 */
struct Adapter
{
    std::string privKey = "";                   /**< Static private key */
    std::string adapterName = "";               /**< Adapter name */
    uint32_t addressBe = 0;                     /**< Adapter IPv4 address (big endian) */
    uint8_t prefixLen = 0;                      /**< Adapter network prefix length */
    uint16_t listeningPortBe = 0;               /**< Adapter listening port (big endian) */
    uint16_t mtu = 0;                           /**< Adapter MTU */
    std::vector<std::string> dns = {};          /**< DNS strings */
    bool createOnly = false;                    /**< Is automatic link up, route configuration and post up / post down command required */
    std::vector<std::string> postUpCmds = {};   /**< Commands to run after the adapter is up (if "", than not set) */
    std::vector<std::string> postDownCmds = {}; /**< Commands to run after the adapter is down (if "", than not set) */

    /** Adapter configuration status */
    struct
    {
        bool hasPrivKey = false;       /**< Flag: has static private key */
        bool hasAdapterName = false;   /**< Flag: has adapter name */
        bool hasAddress = false;       /**< Flag: has address */
        bool hasListeningPort = false; /**< Flag: has listening port */
        bool hasMtu = false;           /**< Flag: has MTU */
        bool hasDns = false;           /**< Flag: has DNS */
        bool hasCreateOnly = false;    /**< Flag: has creaate_only entry */
        bool hasPostUp = false;        /**< Flag: has post_up command */
        bool hasPostDown = false;      /**< Flag: has post_down command */
        bool isValid = true;           /**< Flag: adapter is correctly populated */
    } status;
};

/**
 * @struct Network
 * @brief Describes a single peer network address and prefix length
 */
struct Network
{
    uint32_t networkBe = 0; /**< Peer network (big endian) */
    uint8_t prefixLen = 0;  /**< Peer network prefix length */
};

/**
 * @struct PeerData
 * @brief  Describes a single configuration section of peer and all its parameters
 */
struct Peer
{
    std::string pubKey = "";            /**< Static public key of the peer */
    std::vector<Network> networks = {}; /**< Peer networks */
    uint32_t endpointIpBe = 0;          /**< Peer static IPv4 address (big endian) (still 0 if not set) */
    uint16_t endpointPortBe = 0;        /**< Peer static port (big endian) (still 0 if not set) */
    uint32_t keepalive = 0;             /**< Idle delay to send keepalive to peer (still 0 if not set) */

    /** Peer configuration status */
    struct
    {
        bool hasPubKey = false;    /**< Flag: has static public key */
        bool hasNetwork = false;   /**< Flag: has network */
        bool hasEndpoint = false;  /**< Flag: has static endpoint */
        bool hasKeepalive = false; /**< Flag: has keepalive idle delay */
        bool isValid = true;       /**< Flag: peer is correctly populated */
    } status;
};

/**
 * @class ConfigValidator
 * @brief Checks the configuration and generates the final section structure
 */
class ConfigValidator
{
public:
    /**
     * @brief Obtain the adapters' configuration
     * @return Adapters' configuration
     */
    const std::map<size_t, Adapter>& getAdapters() const;

    /**
     * @brief Obtain the peers' configuration
     * @return Peers' configuration
     */
    const std::map<size_t, Peer>& getPeers() const;

    /**
     * @brief Obtain configuration errors
     * @return Configuration errors
     */
    const std::map<size_t, std::vector<std::string>>& getConfigErrors() const;

    /**
     * @brief Validate the configuration
     * @param [in] rawData Raw data. Entries must be strictly ordered:
     *        data belonging to a section must immediately follow it
     * @return true - if the configuration is valid and complete
     */
    bool validate(const std::vector<RawEntry>& rawData);

    /**
     * @brief Get the description of the last error
     * @return Error description string
     */
    const std::string& getLastErrStr() const;

private:
    /**
     * @brief Append an error message to the error list
     * @param [in] lineNum The line number where the error occurred
     * @param [in] error The description of the error
     */
    void appendError(size_t lineNum, const std::string& error);

    /**
     * @brief Finalize adapter validation
     * @note  Checks that all required parameters are specified
     */
    void finalizeAdapters();

    /**
     * @brief Finalize peer validation
     * @note Checks that all required parameters are specified
     */
    void finalizePeers();

    /**
     * @brief Check for overlapping public keys between peers
     * @note  Overlapping peers are marked as invalid
     * @param [in, out] overlappedPeers Set of peers with overlapping parameters
     */
    void checkPeerPubKeysOverlap(std::set<Peer*>& overlappedPeers);

    /**
     * @brief Check for overlapping networks between peers
     * @note  Overlapping peers are marked as invalid
     * @param [in, out] overlappedPeers Set of peers with overlapping parameters
     */
    void checkPeerNetworksOverlap(std::set<Peer*>& overlappedPeers);

    /**
     * @brief Process the section entry
     * @param [in] rawEntry Entry under review
     * @return true - if the the entry has been processed
     */
    bool procSection(const RawEntry& rawEntry);

    /**
     * @brief Process the private key entry
     * @param [in] rawEntry Entry under review
     * @return true - if the the entry has been processed
     */
    bool procPrivKey(const RawEntry& rawEntry);

    /**
     * @brief Process the adapter name entry
     * @param [in] rawEntry Entry under review
     * @return true - if the the entry has been processed
     */
    bool procAdapterName(const RawEntry& rawEntry);

    /**
     * @brief Process the adapter address entry
     * @param [in] rawEntry Entry under review
     * @return true - if the the entry has been processed
     */
    bool procAddress(const RawEntry& rawEntry);

    /**
     * @brief Process the listening port entry
     * @param [in] rawEntry Entry under review
     * @return true - if the the entry has been processed
     */
    bool procListeningPort(const RawEntry& rawEntry);

    /**
     * @brief Process the MTU entry
     * @param [in] rawEntry Entry under review
     * @return true - if the the entry has been processed
     */
    bool procMtu(const RawEntry& rawEntry);

    /**
     * @brief Process the DNS entry
     * @param [in] rawEntry Entry under review
     * @return true - if the the entry has been processed
     */
    bool procDns(const RawEntry& rawEntry);

    /**
     * @brief Process the create_only entry
     * @param [in] rawEntry Entry under review
     * @return true - if the the entry has been processed
     */
    bool procCreateOnly(const RawEntry& rawEntry);

    /**
     * @brief Process the post up port entry
     * @param [in] rawEntry Entry under review
     * @return true - if the the entry has been processed
     */
    bool procPostUp(const RawEntry& rawEntry);

    /**
     * @brief Process the post down entry
     * @param [in] rawEntry Entry under review
     * @return true - if the the entry has been processed
     */
    bool procPostDown(const RawEntry& rawEntry);

    /**
     * @brief Process the public key entry
     * @param [in] rawEntry Entry under review
     * @return true - if the the entry has been processed
     */
    bool procPubKey(const RawEntry& rawEntry);

    /**
     * @brief Process the network entry
     * @param [in] rawEntry Entry under review
     * @return true - if the the entry has been processed
     */
    bool procNetwork(const RawEntry& rawEntry);

    /**
     * @brief Process the endpoint entry
     * @param [in] rawEntry Entry under review
     * @return true - if the the entry has been processed
     */
    bool procEndpoint(const RawEntry& rawEntry);

    /**
     * @brief Process the keepalive entry
     * @param [in] rawEntry Entry under review
     * @return true - if the the entry has been processed
     */
    bool procKeepalive(const RawEntry& rawEntry);

    /**
     * @brief Process the garbage entry
     * @param [in] rawEntry Record under review
     */
    void procGarbage(const RawEntry& rawEntry);

private:
    std::map<size_t, Adapter> adapters_;
    std::map<size_t, Peer> peers_;

    std::map<size_t, std::vector<std::string>> configErrors_;

    std::string errStr_;
};
