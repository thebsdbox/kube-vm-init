package vtpm

// Values from the TCG TPM 2.0 Library Specification, Part 2 (Structures).

// Structure tags (TPM_ST).
const (
	stRspCommand   uint16 = 0x00C4
	stNull         uint16 = 0x8000
	stNoSessions   uint16 = 0x8001
	stSessions     uint16 = 0x8002
	stAttestNV     uint16 = 0x8014
	stAttestCert   uint16 = 0x8017
	stAttestQuote  uint16 = 0x8018
	stCreation     uint16 = 0x8021
	stVerified     uint16 = 0x8022
	stAuthSecret   uint16 = 0x8023
	stAuthSigned   uint16 = 0x8025
	stHashCheck    uint16 = 0x8024
	generatedValue uint32 = 0xff544347
)

// Startup types (TPM_SU).
const (
	suClear uint16 = 0
	suState uint16 = 1
)

// Session types (TPM_SE).
const (
	seHMAC   uint8 = 0
	sePolicy uint8 = 1
	seTrial  uint8 = 3
)

// Session attributes (TPMA_SESSION).
const (
	sessContinue uint8 = 1 << 0
	sessAuditEx  uint8 = 1 << 1
	sessAuditRst uint8 = 1 << 2
	sessReserved uint8 = 3 << 3
	sessDecrypt  uint8 = 1 << 5
	sessEncrypt  uint8 = 1 << 6
	sessAudit    uint8 = 1 << 7
)

// Response codes (TPM_RC).
const (
	rcSuccess uint32 = 0x000
	rcBadTag  uint32 = 0x01E

	rcVer1          uint32 = 0x100
	rcInitialize    uint32 = rcVer1 + 0x000
	rcFailure       uint32 = rcVer1 + 0x001
	rcAuthMissing   uint32 = rcVer1 + 0x025
	rcPolicy        uint32 = rcVer1 + 0x026
	rcPCRChanged    uint32 = rcVer1 + 0x028
	rcCommandSize   uint32 = rcVer1 + 0x042
	rcCommandCode   uint32 = rcVer1 + 0x043
	rcAuthSize      uint32 = rcVer1 + 0x044
	rcAuthContext   uint32 = rcVer1 + 0x045
	rcNVRange       uint32 = rcVer1 + 0x046
	rcNVSize        uint32 = rcVer1 + 0x047
	rcNVLocked      uint32 = rcVer1 + 0x048
	rcNVAuthz       uint32 = rcVer1 + 0x049
	rcNVUninit      uint32 = rcVer1 + 0x04A
	rcNVSpace       uint32 = rcVer1 + 0x04B
	rcNVDefined     uint32 = rcVer1 + 0x04C
	rcBadContext    uint32 = rcVer1 + 0x050
	rcCpHash        uint32 = rcVer1 + 0x051
	rcParent        uint32 = rcVer1 + 0x052
	rcSensitive     uint32 = rcVer1 + 0x055
	rcDisabled      uint32 = rcVer1 + 0x020
	rcAuthType      uint32 = rcVer1 + 0x024
	rcAuthUnavail   uint32 = rcVer1 + 0x02F
	rcFmt1          uint32 = 0x080
	rcAsymmetric    uint32 = rcFmt1 + 0x001
	rcAttributes    uint32 = rcFmt1 + 0x002
	rcHash          uint32 = rcFmt1 + 0x003
	rcValue         uint32 = rcFmt1 + 0x004
	rcHierarchy     uint32 = rcFmt1 + 0x005
	rcKeySize       uint32 = rcFmt1 + 0x007
	rcMode          uint32 = rcFmt1 + 0x009
	rcType          uint32 = rcFmt1 + 0x00A
	rcHandle        uint32 = rcFmt1 + 0x00B
	rcKDF           uint32 = rcFmt1 + 0x00C
	rcRange         uint32 = rcFmt1 + 0x00D
	rcAuthFail      uint32 = rcFmt1 + 0x00E
	rcNonce         uint32 = rcFmt1 + 0x00F
	rcScheme        uint32 = rcFmt1 + 0x012
	rcSize          uint32 = rcFmt1 + 0x015
	rcSymmetric     uint32 = rcFmt1 + 0x016
	rcInsufficient  uint32 = rcFmt1 + 0x01A
	rcSignature     uint32 = rcFmt1 + 0x01B
	rcKey           uint32 = rcFmt1 + 0x01C
	rcPolicyFail    uint32 = rcFmt1 + 0x01D
	rcIntegrity     uint32 = rcFmt1 + 0x01F
	rcTicket        uint32 = rcFmt1 + 0x020
	rcExpired       uint32 = rcFmt1 + 0x023
	rcPolicyCC      uint32 = rcFmt1 + 0x024
	rcReservedBits  uint32 = rcFmt1 + 0x021
	rcBadAuth       uint32 = rcFmt1 + 0x022
	rcBinding       uint32 = rcFmt1 + 0x025
	rcCurve         uint32 = rcFmt1 + 0x026
	rcECCPoint      uint32 = rcFmt1 + 0x027
	rcWarn          uint32 = 0x900
	rcObjectMemory  uint32 = rcWarn + 0x002
	rcSessionMemory uint32 = rcWarn + 0x003
	rcLocality      uint32 = rcWarn + 0x007
	rcLockout       uint32 = rcWarn + 0x021
	rcNVUnavailable uint32 = rcWarn + 0x023
	rcReferenceH0   uint32 = rcWarn + 0x010
	rcReferenceS0   uint32 = rcWarn + 0x018

	rcP uint32 = 0x040
	rcS uint32 = 0x800
)

// Command codes (TPM_CC).
const (
	ccEvictControl        uint32 = 0x120
	ccNVUndefineSpace     uint32 = 0x122
	ccClear               uint32 = 0x126
	ccClearControl        uint32 = 0x127
	ccHierarchyChangeAuth uint32 = 0x129
	ccNVDefineSpace       uint32 = 0x12A
	ccSetPrimaryPolicy    uint32 = 0x12E
	ccCreatePrimary       uint32 = 0x131
	ccNVIncrement         uint32 = 0x134
	ccNVSetBits           uint32 = 0x135
	ccNVExtend            uint32 = 0x136
	ccNVWrite             uint32 = 0x137
	ccNVWriteLock         uint32 = 0x138
	ccDALockReset         uint32 = 0x139
	ccDAParameters        uint32 = 0x13A
	ccPCREvent            uint32 = 0x13C
	ccPCRReset            uint32 = 0x13D
	ccIncrementalSelfTest uint32 = 0x142
	ccSelfTest            uint32 = 0x143
	ccStartup             uint32 = 0x144
	ccShutdown            uint32 = 0x145
	ccStirRandom          uint32 = 0x146
	ccActivateCredential  uint32 = 0x147
	ccCertify             uint32 = 0x148
	ccNVRead              uint32 = 0x14E
	ccNVReadLock          uint32 = 0x14F
	ccObjectChangeAuth    uint32 = 0x150
	ccPolicySecret        uint32 = 0x151
	ccPolicySigned        uint32 = 0x160
	ccNVCertify           uint32 = 0x184
	ccPolicyNvWritten     uint32 = 0x18F
	ccCreate              uint32 = 0x153
	ccHMAC                uint32 = 0x155
	ccLoad                uint32 = 0x157
	ccQuote               uint32 = 0x158
	ccRSADecrypt          uint32 = 0x159
	ccSign                uint32 = 0x15D
	ccUnseal              uint32 = 0x15E
	ccContextLoad         uint32 = 0x161
	ccContextSave         uint32 = 0x162
	ccFlushContext        uint32 = 0x165
	ccLoadExternal        uint32 = 0x167
	ccMakeCredential      uint32 = 0x168
	ccNVReadPublic        uint32 = 0x169
	ccPolicyAuthorize     uint32 = 0x16A
	ccPolicyAuthValue     uint32 = 0x16B
	ccPolicyCommandCode   uint32 = 0x16C
	ccPolicyLocality      uint32 = 0x16F
	ccPolicyOR            uint32 = 0x171
	ccReadPublic          uint32 = 0x173
	ccRSAEncrypt          uint32 = 0x174
	ccStartAuthSession    uint32 = 0x176
	ccVerifySignature     uint32 = 0x177
	ccGetCapability       uint32 = 0x17A
	ccGetRandom           uint32 = 0x17B
	ccGetTestResult       uint32 = 0x17C
	ccHash                uint32 = 0x17D
	ccPCRRead             uint32 = 0x17E
	ccPolicyPCR           uint32 = 0x17F
	ccPolicyRestart       uint32 = 0x180
	ccReadClock           uint32 = 0x181
	ccPCRExtend           uint32 = 0x182
	ccPolicyGetDigest     uint32 = 0x189
	ccTestParms           uint32 = 0x18A
	ccPolicyPassword      uint32 = 0x18C

	// ccSetLocality is the vendor command the Linux vTPM proxy driver sends
	// to change the locality of subsequent commands.
	ccSetLocality uint32 = 0x20001000
)

// Handles and handle types.
const (
	htPCR        uint8 = 0x00
	htNVIndex    uint8 = 0x01
	htHMACSess   uint8 = 0x02
	htPolicySess uint8 = 0x03
	htPermanent  uint8 = 0x40
	htTransient  uint8 = 0x80
	htPersistent uint8 = 0x81

	rhOwner       uint32 = 0x40000001
	rhNull        uint32 = 0x40000007
	rsPW          uint32 = 0x40000009
	rhLockout     uint32 = 0x4000000A
	rhEndorsement uint32 = 0x4000000B
	rhPlatform    uint32 = 0x4000000C

	transientFirst  uint32 = 0x80000000
	persistentFirst uint32 = 0x81000000
	platformPersist uint32 = 0x81800000
	persistentLast  uint32 = 0x81FFFFFF
)

// Algorithms (TPM_ALG).
const (
	algRSA       uint16 = 0x0001
	algSHA1      uint16 = 0x0004
	algHMAC      uint16 = 0x0005
	algAES       uint16 = 0x0006
	algMGF1      uint16 = 0x0007
	algKeyedHash uint16 = 0x0008
	algXOR       uint16 = 0x000A
	algSHA256    uint16 = 0x000B
	algSHA384    uint16 = 0x000C
	algSHA512    uint16 = 0x000D
	algNull      uint16 = 0x0010
	algRSASSA    uint16 = 0x0014
	algRSAES     uint16 = 0x0015
	algRSAPSS    uint16 = 0x0016
	algOAEP      uint16 = 0x0017
	algECDSA     uint16 = 0x0018
	algECDH      uint16 = 0x0019
	algECDAA     uint16 = 0x001A
	algSM2       uint16 = 0x001B
	algECSchnorr uint16 = 0x001C
	algECMQV     uint16 = 0x001D
	algKDF1_56A  uint16 = 0x0020
	algKDF2      uint16 = 0x0021
	algKDF1_108  uint16 = 0x0022
	algECC       uint16 = 0x0023
	algSymCipher uint16 = 0x0025
	algCFB       uint16 = 0x0043
)

// ECC curves (TPM_ECC_CURVE).
const (
	curveP256 uint16 = 0x0003
	curveP384 uint16 = 0x0004
	curveP521 uint16 = 0x0005
)

// Object attributes (TPMA_OBJECT).
const (
	objFixedTPM            uint32 = 1 << 1
	objStClear             uint32 = 1 << 2
	objFixedParent         uint32 = 1 << 4
	objSensitiveDataOrigin uint32 = 1 << 5
	objUserWithAuth        uint32 = 1 << 6
	objAdminWithPolicy     uint32 = 1 << 7
	objNoDA                uint32 = 1 << 10
	objEncryptedDup        uint32 = 1 << 11
	objRestricted          uint32 = 1 << 16
	objDecrypt             uint32 = 1 << 17
	objSign                uint32 = 1 << 18
	objX509Sign            uint32 = 1 << 19
	objReserved            uint32 = 0xFFF0F309
)

// NV index attributes (TPMA_NV).
const (
	nvPPWrite       uint32 = 1 << 0
	nvOwnerWrite    uint32 = 1 << 1
	nvAuthWrite     uint32 = 1 << 2
	nvPolicyWrite   uint32 = 1 << 3
	nvTypeShift            = 4
	nvTypeMask      uint32 = 0xF << nvTypeShift
	nvPolicyDelete  uint32 = 1 << 10
	nvWriteLocked   uint32 = 1 << 11
	nvWriteAll      uint32 = 1 << 12
	nvWriteDefine   uint32 = 1 << 13
	nvWriteSTClear  uint32 = 1 << 14
	nvGlobalLock    uint32 = 1 << 15
	nvPPRead        uint32 = 1 << 16
	nvOwnerRead     uint32 = 1 << 17
	nvAuthRead      uint32 = 1 << 18
	nvPolicyRead    uint32 = 1 << 19
	nvNoDA          uint32 = 1 << 25
	nvOrderly       uint32 = 1 << 26
	nvClearSTClear  uint32 = 1 << 27
	nvReadLocked    uint32 = 1 << 28
	nvWritten       uint32 = 1 << 29
	nvPlatformCreat uint32 = 1 << 30
	nvReadSTClear   uint32 = 1 << 31
	nvReserved      uint32 = 0x01F00300

	ntOrdinary uint32 = 0
	ntCounter  uint32 = 1
	ntBits     uint32 = 2
	ntExtend   uint32 = 4
)

// Capabilities (TPM_CAP).
const (
	capAlgs         uint32 = 0
	capHandles      uint32 = 1
	capCommands     uint32 = 2
	capPPCommands   uint32 = 3
	capAuditCmds    uint32 = 4
	capPCRs         uint32 = 5
	capTPMProps     uint32 = 6
	capPCRProps     uint32 = 7
	capECCCurves    uint32 = 8
	capAuthPolicies uint32 = 9
	capACT          uint32 = 10
)
