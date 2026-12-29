// Prints the C++26 uring::abi UAPI constants, struct sizes/alignments, and field offsets as JSON
// matching abi_oracle_c.c for automated cross-validation against Linux 7.3 kernel headers.
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string_view>
#include <uring/abi/proofs.hpp>
#include <uring/abi/time.hpp>
#include <uring/abi/uapi_futex.hpp>
#include <uring/abi/uapi_io_uring.hpp>
#include <uring/futex2/futex2.hpp>

namespace {

struct ConstantEntry {
  const char* name;
  bool is_signed;
  std::uint64_t value;
};

struct LayoutEntry {
  const char* name;
  std::size_t size;
  std::size_t align;
};

struct FieldEntry {
  const char* owner;
  const char* name;
  std::size_t offset;
};

template <class T>
constexpr ConstantEntry UnsignedConstant(const char* name, T value) noexcept {
  return {name, false, static_cast<std::uint64_t>(value)};
}

template <class T>
constexpr ConstantEntry SignedConstant(const char* name, T value) noexcept {
  return {name, true, static_cast<std::uint64_t>(static_cast<std::int64_t>(value))};
}

template <class T>
constexpr LayoutEntry MakeLayout(const char* name) noexcept {
  return {name, sizeof(T), alignof(T)};
}

#define UAPI_CONST(uapi_name, cpp_expr) UnsignedConstant(#uapi_name, (cpp_expr))
#define UAPI_SCONST(uapi_name, cpp_expr) SignedConstant(#uapi_name, (cpp_expr))
#define UAPI_LAYOUT(uapi_name, cpp_type) MakeLayout<cpp_type>(#uapi_name)
#define UAPI_FIELD(uapi_struct, uapi_field, cpp_type, cpp_member) \
  FieldEntry { #uapi_struct, #uapi_field, offsetof(cpp_type, cpp_member) }

std::array kConstants = {
    // operations (65 opcodes + LAST)
    UAPI_CONST(IORING_OP_NOP, uring::abi::kOpNop),
    UAPI_CONST(IORING_OP_READV, uring::abi::kOpReadv),
    UAPI_CONST(IORING_OP_WRITEV, uring::abi::kOpWritev),
    UAPI_CONST(IORING_OP_FSYNC, uring::abi::kOpFsync),
    UAPI_CONST(IORING_OP_READ_FIXED, uring::abi::kOpReadFixed),
    UAPI_CONST(IORING_OP_WRITE_FIXED, uring::abi::kOpWriteFixed),
    UAPI_CONST(IORING_OP_POLL_ADD, uring::abi::kOpPollAdd),
    UAPI_CONST(IORING_OP_POLL_REMOVE, uring::abi::kOpPollRemove),
    UAPI_CONST(IORING_OP_SYNC_FILE_RANGE, uring::abi::kOpSyncFileRange),
    UAPI_CONST(IORING_OP_SENDMSG, uring::abi::kOpSendmsg),
    UAPI_CONST(IORING_OP_RECVMSG, uring::abi::kOpRecvmsg),
    UAPI_CONST(IORING_OP_TIMEOUT, uring::abi::kOpTimeout),
    UAPI_CONST(IORING_OP_TIMEOUT_REMOVE, uring::abi::kOpTimeoutRemove),
    UAPI_CONST(IORING_OP_ACCEPT, uring::abi::kOpAccept),
    UAPI_CONST(IORING_OP_ASYNC_CANCEL, uring::abi::kOpAsyncCancel),
    UAPI_CONST(IORING_OP_LINK_TIMEOUT, uring::abi::kOpLinkTimeout),
    UAPI_CONST(IORING_OP_CONNECT, uring::abi::kOpConnect),
    UAPI_CONST(IORING_OP_FALLOCATE, uring::abi::kOpFallocate),
    UAPI_CONST(IORING_OP_OPENAT, uring::abi::kOpOpenat),
    UAPI_CONST(IORING_OP_CLOSE, uring::abi::kOpClose),
    UAPI_CONST(IORING_OP_FILES_UPDATE, uring::abi::kOpFilesUpdate),
    UAPI_CONST(IORING_OP_STATX, uring::abi::kOpStatx),
    UAPI_CONST(IORING_OP_READ, uring::abi::kOpRead),
    UAPI_CONST(IORING_OP_WRITE, uring::abi::kOpWrite),
    UAPI_CONST(IORING_OP_FADVISE, uring::abi::kOpFadvise),
    UAPI_CONST(IORING_OP_MADVISE, uring::abi::kOpMadvise),
    UAPI_CONST(IORING_OP_SEND, uring::abi::kOpSend),
    UAPI_CONST(IORING_OP_RECV, uring::abi::kOpRecv),
    UAPI_CONST(IORING_OP_OPENAT2, uring::abi::kOpOpenat2),
    UAPI_CONST(IORING_OP_EPOLL_CTL, uring::abi::kOpEpollCtl),
    UAPI_CONST(IORING_OP_SPLICE, uring::abi::kOpSplice),
    UAPI_CONST(IORING_OP_PROVIDE_BUFFERS, uring::abi::kOpProvideBuffers),
    UAPI_CONST(IORING_OP_REMOVE_BUFFERS, uring::abi::kOpRemoveBuffers),
    UAPI_CONST(IORING_OP_TEE, uring::abi::kOpTee),
    UAPI_CONST(IORING_OP_SHUTDOWN, uring::abi::kOpShutdown),
    UAPI_CONST(IORING_OP_RENAMEAT, uring::abi::kOpRenameat),
    UAPI_CONST(IORING_OP_UNLINKAT, uring::abi::kOpUnlinkat),
    UAPI_CONST(IORING_OP_MKDIRAT, uring::abi::kOpMkdirat),
    UAPI_CONST(IORING_OP_SYMLINKAT, uring::abi::kOpSymlinkat),
    UAPI_CONST(IORING_OP_LINKAT, uring::abi::kOpLinkat),
    UAPI_CONST(IORING_OP_MSG_RING, uring::abi::kOpMsgRing),
    UAPI_CONST(IORING_OP_FSETXATTR, uring::abi::kOpFsetxattr),
    UAPI_CONST(IORING_OP_SETXATTR, uring::abi::kOpSetxattr),
    UAPI_CONST(IORING_OP_FGETXATTR, uring::abi::kOpFgetxattr),
    UAPI_CONST(IORING_OP_GETXATTR, uring::abi::kOpGetxattr),
    UAPI_CONST(IORING_OP_SOCKET, uring::abi::kOpSocket),
    UAPI_CONST(IORING_OP_URING_CMD, uring::abi::kOpUringCmd),
    UAPI_CONST(IORING_OP_SEND_ZC, uring::abi::kOpSendZc),
    UAPI_CONST(IORING_OP_SENDMSG_ZC, uring::abi::kOpSendmsgZc),
    UAPI_CONST(IORING_OP_READ_MULTISHOT, uring::abi::kOpReadMultishot),
    UAPI_CONST(IORING_OP_WAITID, uring::abi::kOpWaitid),
    UAPI_CONST(IORING_OP_FUTEX_WAIT, uring::abi::kOpFutexWait),
    UAPI_CONST(IORING_OP_FUTEX_WAKE, uring::abi::kOpFutexWake),
    UAPI_CONST(IORING_OP_FUTEX_WAITV, uring::abi::kOpFutexWaitv),
    UAPI_CONST(IORING_OP_FIXED_FD_INSTALL, uring::abi::kOpFixedFdInstall),
    UAPI_CONST(IORING_OP_FTRUNCATE, uring::abi::kOpFtruncate),
    UAPI_CONST(IORING_OP_BIND, uring::abi::kOpBind),
    UAPI_CONST(IORING_OP_LISTEN, uring::abi::kOpListen),
    UAPI_CONST(IORING_OP_RECV_ZC, uring::abi::kOpRecvZc),
    UAPI_CONST(IORING_OP_EPOLL_WAIT, uring::abi::kOpEpollWait),
    UAPI_CONST(IORING_OP_READV_FIXED, uring::abi::kOpReadvFixed),
    UAPI_CONST(IORING_OP_WRITEV_FIXED, uring::abi::kOpWritevFixed),
    UAPI_CONST(IORING_OP_PIPE, uring::abi::kOpPipe),
    UAPI_CONST(IORING_OP_NOP128, uring::abi::kOpNop128),
    UAPI_CONST(IORING_OP_URING_CMD128, uring::abi::kOpUringCmd128),
    UAPI_CONST(IORING_OP_LAST, uring::abi::kOpLast),
    // submission flags
    UAPI_CONST(IOSQE_FIXED_FILE, uring::abi::kSqeFixedFile),
    UAPI_CONST(IOSQE_IO_DRAIN, uring::abi::kSqeIoDrain),
    UAPI_CONST(IOSQE_IO_LINK, uring::abi::kSqeIoLink),
    UAPI_CONST(IOSQE_IO_HARDLINK, uring::abi::kSqeIoHardlink),
    UAPI_CONST(IOSQE_ASYNC, uring::abi::kSqeAsync),
    UAPI_CONST(IOSQE_BUFFER_SELECT, uring::abi::kSqeBufferSelect),
    UAPI_CONST(IOSQE_CQE_SKIP_SUCCESS, uring::abi::kSqeCqeSkipSuccess),
    UAPI_CONST(IOSQE_FIXED_FILE_BIT, uring::abi::kSqeFixedFileBit),
    UAPI_CONST(IOSQE_IO_DRAIN_BIT, uring::abi::kSqeIoDrainBit),
    UAPI_CONST(IOSQE_IO_LINK_BIT, uring::abi::kSqeIoLinkBit),
    UAPI_CONST(IOSQE_IO_HARDLINK_BIT, uring::abi::kSqeIoHardlinkBit),
    UAPI_CONST(IOSQE_ASYNC_BIT, uring::abi::kSqeAsyncBit),
    UAPI_CONST(IOSQE_BUFFER_SELECT_BIT, uring::abi::kSqeBufferSelectBit),
    UAPI_CONST(IOSQE_CQE_SKIP_SUCCESS_BIT, uring::abi::kSqeCqeSkipSuccessBit),
    // setup flags
    UAPI_CONST(IORING_SETUP_IOPOLL, uring::abi::kSetupIoPoll),
    UAPI_CONST(IORING_SETUP_SQPOLL, uring::abi::kSetupSqPoll),
    UAPI_CONST(IORING_SETUP_SQ_AFF, uring::abi::kSetupSqAff),
    UAPI_CONST(IORING_SETUP_CQSIZE, uring::abi::kSetupCqSize),
    UAPI_CONST(IORING_SETUP_CLAMP, uring::abi::kSetupClamp),
    UAPI_CONST(IORING_SETUP_ATTACH_WQ, uring::abi::kSetupAttachWq),
    UAPI_CONST(IORING_SETUP_R_DISABLED, uring::abi::kSetupRDisabled),
    UAPI_CONST(IORING_SETUP_SUBMIT_ALL, uring::abi::kSetupSubmitAll),
    UAPI_CONST(IORING_SETUP_COOP_TASKRUN, uring::abi::kSetupCoopTaskrun),
    UAPI_CONST(IORING_SETUP_TASKRUN_FLAG, uring::abi::kSetupTaskrunFlag),
    UAPI_CONST(IORING_SETUP_SQE128, uring::abi::kSetupSqe128),
    UAPI_CONST(IORING_SETUP_CQE32, uring::abi::kSetupCqe32),
    UAPI_CONST(IORING_SETUP_SINGLE_ISSUER, uring::abi::kSetupSingleIssuer),
    UAPI_CONST(IORING_SETUP_DEFER_TASKRUN, uring::abi::kSetupDeferTaskrun),
    UAPI_CONST(IORING_SETUP_NO_MMAP, uring::abi::kSetupNoMmap),
    UAPI_CONST(IORING_SETUP_REGISTERED_FD_ONLY, uring::abi::kSetupRegisteredFdOnly),
    UAPI_CONST(IORING_SETUP_NO_SQARRAY, uring::abi::kSetupNoSqArray),
    UAPI_CONST(IORING_SETUP_HYBRID_IOPOLL, uring::abi::kSetupHybridIoPoll),
    UAPI_CONST(IORING_SETUP_CQE_MIXED, uring::abi::kSetupCqeMixed),
    UAPI_CONST(IORING_SETUP_SQE_MIXED, uring::abi::kSetupSqeMixed),
    UAPI_CONST(IORING_SETUP_SQ_REWIND, uring::abi::kSetupSqRewind),
    // enter flags
    UAPI_CONST(IORING_ENTER_GETEVENTS, uring::abi::kEnterGetevents),
    UAPI_CONST(IORING_ENTER_SQ_WAKEUP, uring::abi::kEnterSqWakeup),
    UAPI_CONST(IORING_ENTER_SQ_WAIT, uring::abi::kEnterSqWait),
    UAPI_CONST(IORING_ENTER_EXT_ARG, uring::abi::kEnterExtArg),
    UAPI_CONST(IORING_ENTER_REGISTERED_RING, uring::abi::kEnterRegisteredRing),
    UAPI_CONST(IORING_ENTER_ABS_TIMER, uring::abi::kEnterAbsTimer),
    UAPI_CONST(IORING_ENTER_EXT_ARG_REG, uring::abi::kEnterExtArgReg),
    UAPI_CONST(IORING_ENTER_NO_IOWAIT, uring::abi::kEnterNoIowait),
    // feature flags
    UAPI_CONST(IORING_FEAT_SINGLE_MMAP, uring::abi::kFeatSingleMmap),
    UAPI_CONST(IORING_FEAT_NODROP, uring::abi::kFeatNoDrop),
    UAPI_CONST(IORING_FEAT_SUBMIT_STABLE, uring::abi::kFeatSubmitStable),
    UAPI_CONST(IORING_FEAT_RW_CUR_POS, uring::abi::kFeatRwCurPos),
    UAPI_CONST(IORING_FEAT_CUR_PERSONALITY, uring::abi::kFeatCurPersonality),
    UAPI_CONST(IORING_FEAT_FAST_POLL, uring::abi::kFeatFastPoll),
    UAPI_CONST(IORING_FEAT_POLL_32BITS, uring::abi::kFeatPoll32Bits),
    UAPI_CONST(IORING_FEAT_SQPOLL_NONFIXED, uring::abi::kFeatSqPollNonfixed),
    UAPI_CONST(IORING_FEAT_EXT_ARG, uring::abi::kFeatExtArg),
    UAPI_CONST(IORING_FEAT_NATIVE_WORKERS, uring::abi::kFeatNativeWorkers),
    UAPI_CONST(IORING_FEAT_RSRC_TAGS, uring::abi::kFeatRsrcTags),
    UAPI_CONST(IORING_FEAT_CQE_SKIP, uring::abi::kFeatCqeSkip),
    UAPI_CONST(IORING_FEAT_LINKED_FILE, uring::abi::kFeatLinkedFile),
    UAPI_CONST(IORING_FEAT_REG_REG_RING, uring::abi::kFeatRegRegRing),
    UAPI_CONST(IORING_FEAT_RECVSEND_BUNDLE, uring::abi::kFeatRecvsendBundle),
    UAPI_CONST(IORING_FEAT_MIN_TIMEOUT, uring::abi::kFeatMinTimeout),
    UAPI_CONST(IORING_FEAT_RW_ATTR, uring::abi::kFeatRwAttr),
    UAPI_CONST(IORING_FEAT_NO_IOWAIT, uring::abi::kFeatNoIowait),
    // mapped offsets
    UAPI_CONST(IORING_OFF_SQ_RING, uring::abi::kOffSqRing),
    UAPI_CONST(IORING_OFF_CQ_RING, uring::abi::kOffCqRing),
    UAPI_CONST(IORING_OFF_SQES, uring::abi::kOffSqes),
    UAPI_CONST(IORING_OFF_PBUF_RING, uring::abi::kOffPbufRing),
    UAPI_CONST(IORING_OFF_PBUF_SHIFT, uring::abi::kOffPbufShift),
    UAPI_CONST(IORING_OFF_MMAP_MASK, uring::abi::kOffMmapMask),
    // ring flags
    UAPI_CONST(IORING_SQ_NEED_WAKEUP, uring::abi::kSqNeedWakeup),
    UAPI_CONST(IORING_SQ_CQ_OVERFLOW, uring::abi::kSqCqOverflow),
    UAPI_CONST(IORING_SQ_TASKRUN, uring::abi::kSqTaskrun),
    UAPI_CONST(IORING_CQ_EVENTFD_DISABLED, uring::abi::kCqEventfdDisabled),
    // completion flags
    UAPI_CONST(IORING_NOTIF_USAGE_ZC_COPIED, uring::abi::kNotifUsageZcCopied),
    UAPI_CONST(IORING_CQE_F_BUFFER, uring::abi::kCqeBuffer),
    UAPI_CONST(IORING_CQE_F_MORE, uring::abi::kCqeMore),
    UAPI_CONST(IORING_CQE_F_SOCK_NONEMPTY, uring::abi::kCqeSockNonempty),
    UAPI_CONST(IORING_CQE_F_NOTIF, uring::abi::kCqeNotif),
    UAPI_CONST(IORING_CQE_F_BUF_MORE, uring::abi::kCqeBufMore),
    UAPI_CONST(IORING_CQE_F_SKIP, uring::abi::kCqeSkip),
    UAPI_CONST(IORING_CQE_F_32, uring::abi::kCqe32),
    UAPI_CONST(IORING_CQE_BUFFER_SHIFT, uring::abi::kCqeBufferShift),
    UAPI_CONST(IORING_TIMESTAMP_HW_SHIFT, uring::abi::kTimestampHwShift),
    UAPI_CONST(IORING_TIMESTAMP_TYPE_SHIFT, uring::abi::kTimestampTypeShift),
    UAPI_CONST(IORING_CQE_F_TSTAMP_HW, uring::abi::kCqeTstampHw),
    // registration opcodes and flags
    UAPI_CONST(IORING_RSRC_REGISTER_SPARSE, uring::abi::kRsrcRegisterSparse),
    UAPI_SCONST(IORING_REGISTER_FILES_SKIP, uring::abi::kRegisterFilesSkip),
    UAPI_CONST(IO_URING_OP_SUPPORTED, uring::abi::kIoUringOpSupported),
    UAPI_CONST(IORING_REGISTER_BUFFERS, uring::abi::kRegisterBuffers),
    UAPI_CONST(IORING_UNREGISTER_BUFFERS, uring::abi::kUnregisterBuffers),
    UAPI_CONST(IORING_REGISTER_FILES, uring::abi::kRegisterFiles),
    UAPI_CONST(IORING_UNREGISTER_FILES, uring::abi::kUnregisterFiles),
    UAPI_CONST(IORING_REGISTER_EVENTFD, uring::abi::kRegisterEventfd),
    UAPI_CONST(IORING_UNREGISTER_EVENTFD, uring::abi::kUnregisterEventfd),
    UAPI_CONST(IORING_REGISTER_FILES_UPDATE, uring::abi::kRegisterFilesUpdate),
    UAPI_CONST(IORING_REGISTER_EVENTFD_ASYNC, uring::abi::kRegisterEventfdAsync),
    UAPI_CONST(IORING_REGISTER_PROBE, uring::abi::kRegisterProbe),
    UAPI_CONST(IORING_REGISTER_PERSONALITY, uring::abi::kRegisterPersonality),
    UAPI_CONST(IORING_UNREGISTER_PERSONALITY, uring::abi::kUnregisterPersonality),
    UAPI_CONST(IORING_REGISTER_RESTRICTIONS, uring::abi::kRegisterRestrictions),
    UAPI_CONST(IORING_REGISTER_ENABLE_RINGS, uring::abi::kRegisterEnableRings),
    UAPI_CONST(IORING_REGISTER_FILES2, uring::abi::kRegisterFiles2),
    UAPI_CONST(IORING_REGISTER_FILES_UPDATE2, uring::abi::kRegisterFilesUpdate2),
    UAPI_CONST(IORING_REGISTER_BUFFERS2, uring::abi::kRegisterBuffers2),
    UAPI_CONST(IORING_REGISTER_BUFFERS_UPDATE, uring::abi::kRegisterBuffersUpdate),
    UAPI_CONST(IORING_REGISTER_IOWQ_AFF, uring::abi::kRegisterIoWqAff),
    UAPI_CONST(IORING_UNREGISTER_IOWQ_AFF, uring::abi::kUnregisterIoWqAff),
    UAPI_CONST(IORING_REGISTER_IOWQ_MAX_WORKERS, uring::abi::kRegisterIoWqMaxWorkers),
    UAPI_CONST(IORING_REGISTER_RING_FDS, uring::abi::kRegisterRingFds),
    UAPI_CONST(IORING_UNREGISTER_RING_FDS, uring::abi::kUnregisterRingFds),
    UAPI_CONST(IORING_REGISTER_PBUF_RING, uring::abi::kRegisterPbufRing),
    UAPI_CONST(IORING_UNREGISTER_PBUF_RING, uring::abi::kUnregisterPbufRing),
    UAPI_CONST(IORING_REGISTER_SYNC_CANCEL, uring::abi::kRegisterSyncCancel),
    UAPI_CONST(IORING_REGISTER_FILE_ALLOC_RANGE, uring::abi::kRegisterFileAllocRange),
    UAPI_CONST(IORING_REGISTER_PBUF_STATUS, uring::abi::kRegisterPbufStatus),
    UAPI_CONST(IORING_REGISTER_NAPI, uring::abi::kRegisterNapi),
    UAPI_CONST(IORING_UNREGISTER_NAPI, uring::abi::kUnregisterNapi),
    UAPI_CONST(IORING_REGISTER_CLOCK, uring::abi::kRegisterClock),
    UAPI_CONST(IORING_REGISTER_CLONE_BUFFERS, uring::abi::kRegisterCloneBuffers),
    UAPI_CONST(IORING_REGISTER_SEND_MSG_RING, uring::abi::kRegisterSendMsgRing),
    UAPI_CONST(IORING_REGISTER_ZCRX_IFQ, uring::abi::kRegisterZcrxIfq),
    UAPI_CONST(IORING_REGISTER_RESIZE_RINGS, uring::abi::kRegisterResizeRings),
    UAPI_CONST(IORING_REGISTER_MEM_REGION, uring::abi::kRegisterMemRegion),
    UAPI_CONST(IORING_REGISTER_QUERY, uring::abi::kRegisterQuery),
    UAPI_CONST(IORING_REGISTER_ZCRX_CTRL, uring::abi::kRegisterZcrxCtrl),
    UAPI_CONST(IORING_REGISTER_BPF_FILTER, uring::abi::kRegisterBpfFilter),
    UAPI_CONST(IORING_REGISTER_LAST, uring::abi::kRegisterLast),
    UAPI_CONST(IORING_REGISTER_USE_REGISTERED_RING, uring::abi::kRegisterUseRegisteredRing),
    UAPI_CONST(IORING_MEM_REGION_TYPE_USER, uring::abi::kMemRegionTypeUser),
    UAPI_CONST(IORING_MEM_REGION_REG_WAIT_ARG, uring::abi::kMemRegionRegWaitArg),
    UAPI_CONST(IORING_REGISTER_SRC_REGISTERED, uring::abi::kRegisterSrcRegistered),
    UAPI_CONST(IORING_REGISTER_DST_REPLACE, uring::abi::kRegisterDstReplace),
    UAPI_CONST(IORING_RESTRICTION_REGISTER_OP, uring::abi::kRestrictionRegisterOp),
    UAPI_CONST(IORING_RESTRICTION_SQE_OP, uring::abi::kRestrictionSqeOp),
    UAPI_CONST(IORING_RESTRICTION_SQE_FLAGS_ALLOWED, uring::abi::kRestrictionSqeFlagsAllowed),
    UAPI_CONST(IORING_RESTRICTION_SQE_FLAGS_REQUIRED, uring::abi::kRestrictionSqeFlagsRequired),
    UAPI_CONST(IORING_RESTRICTION_LAST, uring::abi::kRestrictionLast),
    UAPI_CONST(IORING_REG_WAIT_TS, uring::abi::kRegWaitTs),
    // provided buffers
    UAPI_CONST(IOU_PBUF_RING_MMAP, uring::abi::kPbufRingMmap),
    UAPI_CONST(IOU_PBUF_RING_INC, uring::abi::kPbufRingInc),
    // busy polling
    UAPI_CONST(IO_URING_NAPI_REGISTER_OP, uring::abi::kIoUringNapiRegisterOp),
    UAPI_CONST(IO_URING_NAPI_STATIC_ADD_ID, uring::abi::kIoUringNapiStaticAddId),
    UAPI_CONST(IO_URING_NAPI_STATIC_DEL_ID, uring::abi::kIoUringNapiStaticDelId),
    UAPI_CONST(IO_URING_NAPI_TRACKING_DYNAMIC, uring::abi::kIoUringNapiTrackingDynamic),
    UAPI_CONST(IO_URING_NAPI_TRACKING_STATIC, uring::abi::kIoUringNapiTrackingStatic),
    UAPI_CONST(IO_URING_NAPI_TRACKING_INACTIVE, uring::abi::kIoUringNapiTrackingInactive),
    // per-operation flags
    UAPI_CONST(IORING_RW_ATTR_FLAG_PI, uring::abi::kRwAttrFlagPi),
    UAPI_CONST(IORING_FILE_INDEX_ALLOC, uring::abi::kFileIndexAlloc),
    UAPI_CONST(IORING_URING_CMD_FIXED, uring::abi::kUringCmdFixed),
    UAPI_CONST(IORING_URING_CMD_MULTISHOT, uring::abi::kUringCmdMultishot),
    UAPI_CONST(IORING_URING_CMD_MASK, uring::abi::kUringCmdMask),
    UAPI_CONST(IORING_FSYNC_DATASYNC, uring::abi::kFsyncDatasync),
    UAPI_CONST(IORING_TIMEOUT_ABS, uring::abi::kTimeoutAbs),
    UAPI_CONST(IORING_TIMEOUT_UPDATE, uring::abi::kTimeoutUpdate),
    UAPI_CONST(IORING_TIMEOUT_BOOTTIME, uring::abi::kTimeoutBoottime),
    UAPI_CONST(IORING_TIMEOUT_REALTIME, uring::abi::kTimeoutRealtime),
    UAPI_CONST(IORING_LINK_TIMEOUT_UPDATE, uring::abi::kLinkTimeoutUpdate),
    UAPI_CONST(IORING_TIMEOUT_ETIME_SUCCESS, uring::abi::kTimeoutEtimeSuccess),
    UAPI_CONST(IORING_TIMEOUT_MULTISHOT, uring::abi::kTimeoutMultishot),
    UAPI_CONST(IORING_TIMEOUT_CLOCK_MASK, uring::abi::kTimeoutClockMask),
    UAPI_CONST(IORING_TIMEOUT_UPDATE_MASK, uring::abi::kTimeoutUpdateMask),
    UAPI_CONST(IORING_POLL_ADD_MULTI, uring::abi::kPollAddMulti),
    UAPI_CONST(IORING_POLL_UPDATE_EVENTS, uring::abi::kPollUpdateEvents),
    UAPI_CONST(IORING_POLL_UPDATE_USER_DATA, uring::abi::kPollUpdateUserData),
    UAPI_CONST(IORING_POLL_ADD_LEVEL, uring::abi::kPollAddLevel),
    UAPI_CONST(IORING_ASYNC_CANCEL_ALL, uring::abi::kAsyncCancelAll),
    UAPI_CONST(IORING_ASYNC_CANCEL_FD, uring::abi::kAsyncCancelFd),
    UAPI_CONST(IORING_ASYNC_CANCEL_ANY, uring::abi::kAsyncCancelAny),
    UAPI_CONST(IORING_ASYNC_CANCEL_FD_FIXED, uring::abi::kAsyncCancelFdFixed),
    UAPI_CONST(IORING_ASYNC_CANCEL_USERDATA, uring::abi::kAsyncCancelUserdata),
    UAPI_CONST(IORING_ASYNC_CANCEL_OP, uring::abi::kAsyncCancelOp),
    UAPI_CONST(IORING_RECVSEND_POLL_FIRST, uring::abi::kRecvsendPollFirst),
    UAPI_CONST(IORING_RECV_MULTISHOT, uring::abi::kRecvMultishot),
    UAPI_CONST(IORING_RECVSEND_FIXED_BUF, uring::abi::kRecvsendFixedBuf),
    UAPI_CONST(IORING_SEND_ZC_REPORT_USAGE, uring::abi::kSendZcReportUsage),
    UAPI_CONST(IORING_RECVSEND_BUNDLE, uring::abi::kRecvsendBundle),
    UAPI_CONST(IORING_SEND_VECTORIZED, uring::abi::kSendVectorized),
    UAPI_CONST(IORING_ACCEPT_MULTISHOT, uring::abi::kAcceptMultishot),
    UAPI_CONST(IORING_ACCEPT_DONTWAIT, uring::abi::kAcceptDontwait),
    UAPI_CONST(IORING_ACCEPT_POLL_FIRST, uring::abi::kAcceptPollFirst),
    UAPI_CONST(IORING_MSG_RING_CQE_SKIP, uring::abi::kMsgRingCqeSkip),
    UAPI_CONST(IORING_MSG_RING_FLAGS_PASS, uring::abi::kMsgRingFlagsPass),
    UAPI_CONST(IORING_FIXED_FD_NO_CLOEXEC, uring::abi::kFixedFdNoCloexec),
    UAPI_CONST(IORING_NOP_INJECT_RESULT, uring::abi::kNopInjectResult),
    UAPI_CONST(IORING_NOP_FILE, uring::abi::kNopFile),
    UAPI_CONST(IORING_NOP_FIXED_FILE, uring::abi::kNopFixedFile),
    UAPI_CONST(IORING_NOP_FIXED_BUFFER, uring::abi::kNopFixedBuffer),
    UAPI_CONST(IORING_NOP_TW, uring::abi::kNopTw),
    UAPI_CONST(IORING_NOP_CQE32, uring::abi::kNopCqe32),
    UAPI_CONST(IORING_MSG_DATA, uring::abi::kMsgData),
    UAPI_CONST(IORING_MSG_SEND_FD, uring::abi::kMsgSendFd),
    // zero-copy receive
    UAPI_CONST(IORING_ZCRX_AREA_SHIFT, uring::abi::kZcrxAreaShift),
    UAPI_CONST(IORING_ZCRX_AREA_MASK, uring::abi::kZcrxAreaMask),
    UAPI_CONST(IORING_ZCRX_AREA_DMABUF, uring::abi::kZcrxAreaDmabuf),
    // futex2
    UAPI_CONST(FUTEX2_SIZE_U8, uring::abi::kFutex2SizeU8),
    UAPI_CONST(FUTEX2_SIZE_U16, uring::abi::kFutex2SizeU16),
    UAPI_CONST(FUTEX2_SIZE_U32, uring::abi::kFutex2SizeU32),
    UAPI_CONST(FUTEX2_SIZE_U64, uring::abi::kFutex2SizeU64),
    UAPI_CONST(FUTEX2_NUMA, uring::abi::kFutex2Numa),
    UAPI_CONST(FUTEX2_MPOL, uring::abi::kFutex2Mpol),
    UAPI_CONST(FUTEX2_PRIVATE, uring::abi::kFutex2Private),
    UAPI_CONST(FUTEX2_SIZE_MASK, uring::abi::kFutex2SizeMask),
    UAPI_SCONST(FUTEX_NO_NODE, static_cast<std::int32_t>(uring::abi::kFutexNoNode)),
    UAPI_CONST(FUTEX_WAITV_MAX, uring::abi::kFutexWaitvMax),
    UAPI_CONST(FUTEX_BITSET_MATCH_ANY, uring::futex2::kFutexBitsetMatchAny),
};

std::array kLayouts = {
    UAPI_LAYOUT(io_uring_sqe, uring::abi::FlatSqe),
    UAPI_LAYOUT(io_uring_cqe, uring::abi::FlatCqe),
    UAPI_LAYOUT(io_sqring_offsets, uring::abi::IoSqringOffsets),
    UAPI_LAYOUT(io_cqring_offsets, uring::abi::IoCqringOffsets),
    UAPI_LAYOUT(io_uring_params, uring::abi::IoUringParams),
    UAPI_LAYOUT(io_uring_region_desc, uring::abi::IoUringRegionDesc),
    UAPI_LAYOUT(io_uring_mem_region_reg, uring::abi::IoUringMemRegionReg),
    UAPI_LAYOUT(io_uring_rsrc_register, uring::abi::IoUringRsrcRegister),
    UAPI_LAYOUT(io_uring_rsrc_update, uring::abi::IoUringRsrcUpdate),
    UAPI_LAYOUT(io_uring_rsrc_update2, uring::abi::IoUringRsrcUpdate2),
    UAPI_LAYOUT(io_uring_probe_op, uring::abi::IoUringProbeOp),
    UAPI_LAYOUT(io_uring_probe, uring::abi::IoUringProbe),
    UAPI_LAYOUT(io_uring_restriction, uring::abi::IoUringRestriction),
    UAPI_LAYOUT(io_uring_clock_register, uring::abi::IoUringClockRegister),
    UAPI_LAYOUT(io_uring_clone_buffers, uring::abi::IoUringCloneBuffers),
    UAPI_LAYOUT(io_uring_buf, uring::abi::IoUringBuf),
    UAPI_LAYOUT(io_uring_buf_ring, uring::abi::IoUringBufRing),
    UAPI_LAYOUT(io_uring_buf_reg, uring::abi::IoUringBufReg),
    UAPI_LAYOUT(io_uring_buf_status, uring::abi::IoUringBufStatus),
    UAPI_LAYOUT(io_uring_napi, uring::abi::IoUringNapi),
    UAPI_LAYOUT(io_uring_getevents_arg, uring::abi::IoUringGeteventsArg),
    UAPI_LAYOUT(io_uring_sync_cancel_reg, uring::abi::IoUringSyncCancelReg),
    UAPI_LAYOUT(io_uring_file_index_range, uring::abi::IoUringFileIndexRange),
    UAPI_LAYOUT(io_uring_zcrx_rqe, uring::abi::IoUringZcrxRqe),
    UAPI_LAYOUT(io_uring_zcrx_offsets, uring::abi::IoUringZcrxOffsets),
    UAPI_LAYOUT(io_uring_zcrx_area_reg, uring::abi::IoUringZcrxAreaReg),
    UAPI_LAYOUT(io_uring_zcrx_ifq_reg, uring::abi::IoUringZcrxIfqReg),
    UAPI_LAYOUT(io_uring_query_hdr, uring::abi::IoUringQueryHdr),
    UAPI_LAYOUT(io_uring_query_opcode, uring::abi::IoUringQueryOpcode),
    UAPI_LAYOUT(futex_waitv, uring::abi::FutexWaitv),
    UAPI_LAYOUT(__kernel_timespec, uring::abi::KernelTimespec),
};

std::array kFields = {
    // io_uring_sqe (FlatSqe)
    UAPI_FIELD(io_uring_sqe, opcode, uring::abi::FlatSqe, opcode),
    UAPI_FIELD(io_uring_sqe, flags, uring::abi::FlatSqe, flags),
    UAPI_FIELD(io_uring_sqe, ioprio, uring::abi::FlatSqe, ioprio),
    UAPI_FIELD(io_uring_sqe, fd, uring::abi::FlatSqe, fd),
    UAPI_FIELD(io_uring_sqe, off, uring::abi::FlatSqe, offset),
    UAPI_FIELD(io_uring_sqe, addr2, uring::abi::FlatSqe, offset),
    UAPI_FIELD(io_uring_sqe, cmd_op, uring::abi::FlatSqe, offset),
    UAPI_FIELD(io_uring_sqe, addr, uring::abi::FlatSqe, address),
    UAPI_FIELD(io_uring_sqe, splice_off_in, uring::abi::FlatSqe, address),
    UAPI_FIELD(io_uring_sqe, len, uring::abi::FlatSqe, len),
    UAPI_FIELD(io_uring_sqe, rw_flags, uring::abi::FlatSqe, operation_flags),
    UAPI_FIELD(io_uring_sqe, fsync_flags, uring::abi::FlatSqe, operation_flags),
    UAPI_FIELD(io_uring_sqe, poll32_events, uring::abi::FlatSqe, operation_flags),
    UAPI_FIELD(io_uring_sqe, sync_range_flags, uring::abi::FlatSqe, operation_flags),
    UAPI_FIELD(io_uring_sqe, msg_flags, uring::abi::FlatSqe, operation_flags),
    UAPI_FIELD(io_uring_sqe, timeout_flags, uring::abi::FlatSqe, operation_flags),
    UAPI_FIELD(io_uring_sqe, accept_flags, uring::abi::FlatSqe, operation_flags),
    UAPI_FIELD(io_uring_sqe, cancel_flags, uring::abi::FlatSqe, operation_flags),
    UAPI_FIELD(io_uring_sqe, open_flags, uring::abi::FlatSqe, operation_flags),
    UAPI_FIELD(io_uring_sqe, statx_flags, uring::abi::FlatSqe, operation_flags),
    UAPI_FIELD(io_uring_sqe, fadvise_advice, uring::abi::FlatSqe, operation_flags),
    UAPI_FIELD(io_uring_sqe, splice_flags, uring::abi::FlatSqe, operation_flags),
    UAPI_FIELD(io_uring_sqe, rename_flags, uring::abi::FlatSqe, operation_flags),
    UAPI_FIELD(io_uring_sqe, unlink_flags, uring::abi::FlatSqe, operation_flags),
    UAPI_FIELD(io_uring_sqe, hardlink_flags, uring::abi::FlatSqe, operation_flags),
    UAPI_FIELD(io_uring_sqe, xattr_flags, uring::abi::FlatSqe, operation_flags),
    UAPI_FIELD(io_uring_sqe, msg_ring_flags, uring::abi::FlatSqe, operation_flags),
    UAPI_FIELD(io_uring_sqe, uring_cmd_flags, uring::abi::FlatSqe, operation_flags),
    UAPI_FIELD(io_uring_sqe, waitid_flags, uring::abi::FlatSqe, operation_flags),
    UAPI_FIELD(io_uring_sqe, futex_flags, uring::abi::FlatSqe, operation_flags),
    UAPI_FIELD(io_uring_sqe, install_fd_flags, uring::abi::FlatSqe, operation_flags),
    UAPI_FIELD(io_uring_sqe, nop_flags, uring::abi::FlatSqe, operation_flags),
    UAPI_FIELD(io_uring_sqe, pipe_flags, uring::abi::FlatSqe, operation_flags),
    UAPI_FIELD(io_uring_sqe, user_data, uring::abi::FlatSqe, user_data),
    UAPI_FIELD(io_uring_sqe, buf_index, uring::abi::FlatSqe, buffer_index),
    UAPI_FIELD(io_uring_sqe, buf_group, uring::abi::FlatSqe, buffer_index),
    UAPI_FIELD(io_uring_sqe, personality, uring::abi::FlatSqe, personality),
    UAPI_FIELD(io_uring_sqe, splice_fd_in, uring::abi::FlatSqe, file_or_splice),
    UAPI_FIELD(io_uring_sqe, file_index, uring::abi::FlatSqe, file_or_splice),
    UAPI_FIELD(io_uring_sqe, zcrx_ifq_idx, uring::abi::FlatSqe, file_or_splice),
    UAPI_FIELD(io_uring_sqe, optlen, uring::abi::FlatSqe, file_or_splice),
    UAPI_FIELD(io_uring_sqe, addr_len, uring::abi::FlatSqe, file_or_splice),
    UAPI_FIELD(io_uring_sqe, addr3, uring::abi::FlatSqe, address3),
    UAPI_FIELD(io_uring_sqe, optval, uring::abi::FlatSqe, address3),
    // io_uring_cqe
    UAPI_FIELD(io_uring_cqe, user_data, uring::abi::FlatCqe, user_data),
    UAPI_FIELD(io_uring_cqe, res, uring::abi::FlatCqe, res),
    UAPI_FIELD(io_uring_cqe, flags, uring::abi::FlatCqe, flags),
    // io_sqring_offsets
    UAPI_FIELD(io_sqring_offsets, head, uring::abi::IoSqringOffsets, head),
    UAPI_FIELD(io_sqring_offsets, tail, uring::abi::IoSqringOffsets, tail),
    UAPI_FIELD(io_sqring_offsets, ring_mask, uring::abi::IoSqringOffsets, ring_mask),
    UAPI_FIELD(io_sqring_offsets, ring_entries, uring::abi::IoSqringOffsets, ring_entries),
    UAPI_FIELD(io_sqring_offsets, flags, uring::abi::IoSqringOffsets, flags),
    UAPI_FIELD(io_sqring_offsets, dropped, uring::abi::IoSqringOffsets, dropped),
    UAPI_FIELD(io_sqring_offsets, array, uring::abi::IoSqringOffsets, array),
    UAPI_FIELD(io_sqring_offsets, resv1, uring::abi::IoSqringOffsets, resv1),
    UAPI_FIELD(io_sqring_offsets, user_addr, uring::abi::IoSqringOffsets, user_addr),
    // io_cqring_offsets
    UAPI_FIELD(io_cqring_offsets, head, uring::abi::IoCqringOffsets, head),
    UAPI_FIELD(io_cqring_offsets, tail, uring::abi::IoCqringOffsets, tail),
    UAPI_FIELD(io_cqring_offsets, ring_mask, uring::abi::IoCqringOffsets, ring_mask),
    UAPI_FIELD(io_cqring_offsets, ring_entries, uring::abi::IoCqringOffsets, ring_entries),
    UAPI_FIELD(io_cqring_offsets, overflow, uring::abi::IoCqringOffsets, overflow),
    UAPI_FIELD(io_cqring_offsets, cqes, uring::abi::IoCqringOffsets, cqes),
    UAPI_FIELD(io_cqring_offsets, flags, uring::abi::IoCqringOffsets, flags),
    UAPI_FIELD(io_cqring_offsets, resv1, uring::abi::IoCqringOffsets, resv1),
    UAPI_FIELD(io_cqring_offsets, user_addr, uring::abi::IoCqringOffsets, user_addr),
    // io_uring_params
    UAPI_FIELD(io_uring_params, sq_entries, uring::abi::IoUringParams, sq_entries),
    UAPI_FIELD(io_uring_params, cq_entries, uring::abi::IoUringParams, cq_entries),
    UAPI_FIELD(io_uring_params, flags, uring::abi::IoUringParams, flags),
    UAPI_FIELD(io_uring_params, sq_thread_cpu, uring::abi::IoUringParams, sq_thread_cpu),
    UAPI_FIELD(io_uring_params, sq_thread_idle, uring::abi::IoUringParams, sq_thread_idle),
    UAPI_FIELD(io_uring_params, features, uring::abi::IoUringParams, features),
    UAPI_FIELD(io_uring_params, wq_fd, uring::abi::IoUringParams, wq_fd),
    UAPI_FIELD(io_uring_params, resv, uring::abi::IoUringParams, resv),
    UAPI_FIELD(io_uring_params, sq_off, uring::abi::IoUringParams, sq_off),
    UAPI_FIELD(io_uring_params, cq_off, uring::abi::IoUringParams, cq_off),
    // io_uring_region_desc
    UAPI_FIELD(io_uring_region_desc, user_addr, uring::abi::IoUringRegionDesc, user_addr),
    UAPI_FIELD(io_uring_region_desc, size, uring::abi::IoUringRegionDesc, size),
    UAPI_FIELD(io_uring_region_desc, flags, uring::abi::IoUringRegionDesc, flags),
    UAPI_FIELD(io_uring_region_desc, id, uring::abi::IoUringRegionDesc, id),
    UAPI_FIELD(io_uring_region_desc, mmap_offset, uring::abi::IoUringRegionDesc, mmap_offset),
    UAPI_FIELD(io_uring_region_desc, __resv, uring::abi::IoUringRegionDesc, resv),
    // io_uring_mem_region_reg
    UAPI_FIELD(io_uring_mem_region_reg, region_uptr, uring::abi::IoUringMemRegionReg, region_uptr),
    UAPI_FIELD(io_uring_mem_region_reg, flags, uring::abi::IoUringMemRegionReg, flags),
    UAPI_FIELD(io_uring_mem_region_reg, __resv, uring::abi::IoUringMemRegionReg, resv),
    // io_uring_rsrc_register
    UAPI_FIELD(io_uring_rsrc_register, nr, uring::abi::IoUringRsrcRegister, nr),
    UAPI_FIELD(io_uring_rsrc_register, flags, uring::abi::IoUringRsrcRegister, flags),
    UAPI_FIELD(io_uring_rsrc_register, resv2, uring::abi::IoUringRsrcRegister, resv2),
    UAPI_FIELD(io_uring_rsrc_register, data, uring::abi::IoUringRsrcRegister, data),
    UAPI_FIELD(io_uring_rsrc_register, tags, uring::abi::IoUringRsrcRegister, tags),
    // io_uring_rsrc_update
    UAPI_FIELD(io_uring_rsrc_update, offset, uring::abi::IoUringRsrcUpdate, offset),
    UAPI_FIELD(io_uring_rsrc_update, resv, uring::abi::IoUringRsrcUpdate, resv),
    UAPI_FIELD(io_uring_rsrc_update, data, uring::abi::IoUringRsrcUpdate, data),
    // io_uring_rsrc_update2
    UAPI_FIELD(io_uring_rsrc_update2, offset, uring::abi::IoUringRsrcUpdate2, offset),
    UAPI_FIELD(io_uring_rsrc_update2, resv, uring::abi::IoUringRsrcUpdate2, resv),
    UAPI_FIELD(io_uring_rsrc_update2, data, uring::abi::IoUringRsrcUpdate2, data),
    UAPI_FIELD(io_uring_rsrc_update2, tags, uring::abi::IoUringRsrcUpdate2, tags),
    UAPI_FIELD(io_uring_rsrc_update2, nr, uring::abi::IoUringRsrcUpdate2, nr),
    UAPI_FIELD(io_uring_rsrc_update2, resv2, uring::abi::IoUringRsrcUpdate2, resv2),
    // io_uring_probe_op
    UAPI_FIELD(io_uring_probe_op, op, uring::abi::IoUringProbeOp, op),
    UAPI_FIELD(io_uring_probe_op, resv, uring::abi::IoUringProbeOp, resv),
    UAPI_FIELD(io_uring_probe_op, flags, uring::abi::IoUringProbeOp, flags),
    UAPI_FIELD(io_uring_probe_op, resv2, uring::abi::IoUringProbeOp, resv2),
    // io_uring_probe
    UAPI_FIELD(io_uring_probe, last_op, uring::abi::IoUringProbe, last_op),
    UAPI_FIELD(io_uring_probe, ops_len, uring::abi::IoUringProbe, ops_len),
    UAPI_FIELD(io_uring_probe, resv, uring::abi::IoUringProbe, resv),
    UAPI_FIELD(io_uring_probe, resv2, uring::abi::IoUringProbe, resv2),
    // io_uring_restriction
    UAPI_FIELD(io_uring_restriction, opcode, uring::abi::IoUringRestriction, opcode),
    UAPI_FIELD(io_uring_restriction, register_op, uring::abi::IoUringRestriction, operation),
    UAPI_FIELD(io_uring_restriction, sqe_op, uring::abi::IoUringRestriction, operation),
    UAPI_FIELD(io_uring_restriction, sqe_flags, uring::abi::IoUringRestriction, operation),
    UAPI_FIELD(io_uring_restriction, resv, uring::abi::IoUringRestriction, resv),
    UAPI_FIELD(io_uring_restriction, resv2, uring::abi::IoUringRestriction, resv2),
    // io_uring_clock_register
    UAPI_FIELD(io_uring_clock_register, clockid, uring::abi::IoUringClockRegister, clockid),
    UAPI_FIELD(io_uring_clock_register, __resv, uring::abi::IoUringClockRegister, resv),
    // io_uring_clone_buffers
    UAPI_FIELD(io_uring_clone_buffers, src_fd, uring::abi::IoUringCloneBuffers, src_fd),
    UAPI_FIELD(io_uring_clone_buffers, flags, uring::abi::IoUringCloneBuffers, flags),
    UAPI_FIELD(io_uring_clone_buffers, src_off, uring::abi::IoUringCloneBuffers, src_off),
    UAPI_FIELD(io_uring_clone_buffers, dst_off, uring::abi::IoUringCloneBuffers, dst_off),
    UAPI_FIELD(io_uring_clone_buffers, nr, uring::abi::IoUringCloneBuffers, nr),
    UAPI_FIELD(io_uring_clone_buffers, pad, uring::abi::IoUringCloneBuffers, pad),
    // io_uring_buf
    UAPI_FIELD(io_uring_buf, addr, uring::abi::IoUringBuf, addr),
    UAPI_FIELD(io_uring_buf, len, uring::abi::IoUringBuf, len),
    UAPI_FIELD(io_uring_buf, bid, uring::abi::IoUringBuf, bid),
    UAPI_FIELD(io_uring_buf, resv, uring::abi::IoUringBuf, resv),
    // io_uring_buf_ring
    UAPI_FIELD(io_uring_buf_ring, resv1, uring::abi::IoUringBufRing, resv1),
    UAPI_FIELD(io_uring_buf_ring, resv2, uring::abi::IoUringBufRing, resv2),
    UAPI_FIELD(io_uring_buf_ring, resv3, uring::abi::IoUringBufRing, resv3),
    UAPI_FIELD(io_uring_buf_ring, tail, uring::abi::IoUringBufRing, tail),
    // io_uring_buf_reg
    UAPI_FIELD(io_uring_buf_reg, ring_addr, uring::abi::IoUringBufReg, ring_addr),
    UAPI_FIELD(io_uring_buf_reg, ring_entries, uring::abi::IoUringBufReg, ring_entries),
    UAPI_FIELD(io_uring_buf_reg, bgid, uring::abi::IoUringBufReg, bgid),
    UAPI_FIELD(io_uring_buf_reg, flags, uring::abi::IoUringBufReg, flags),
    UAPI_FIELD(io_uring_buf_reg, min_left, uring::abi::IoUringBufReg, min_left),
    UAPI_FIELD(io_uring_buf_reg, resv, uring::abi::IoUringBufReg, resv),
    // io_uring_buf_status
    UAPI_FIELD(io_uring_buf_status, buf_group, uring::abi::IoUringBufStatus, buf_group),
    UAPI_FIELD(io_uring_buf_status, head, uring::abi::IoUringBufStatus, head),
    UAPI_FIELD(io_uring_buf_status, resv, uring::abi::IoUringBufStatus, resv),
    // io_uring_napi
    UAPI_FIELD(io_uring_napi, busy_poll_to, uring::abi::IoUringNapi, busy_poll_to),
    UAPI_FIELD(io_uring_napi, prefer_busy_poll, uring::abi::IoUringNapi, prefer_busy_poll),
    UAPI_FIELD(io_uring_napi, opcode, uring::abi::IoUringNapi, opcode),
    UAPI_FIELD(io_uring_napi, pad, uring::abi::IoUringNapi, pad),
    UAPI_FIELD(io_uring_napi, op_param, uring::abi::IoUringNapi, op_param),
    UAPI_FIELD(io_uring_napi, resv, uring::abi::IoUringNapi, resv),
    // io_uring_getevents_arg
    UAPI_FIELD(io_uring_getevents_arg, sigmask, uring::abi::IoUringGeteventsArg, sigmask),
    UAPI_FIELD(io_uring_getevents_arg, sigmask_sz, uring::abi::IoUringGeteventsArg, sigmask_sz),
    UAPI_FIELD(io_uring_getevents_arg, min_wait_usec, uring::abi::IoUringGeteventsArg, min_wait_usec),
    UAPI_FIELD(io_uring_getevents_arg, ts, uring::abi::IoUringGeteventsArg, ts),
    // io_uring_sync_cancel_reg
    UAPI_FIELD(io_uring_sync_cancel_reg, addr, uring::abi::IoUringSyncCancelReg, addr),
    UAPI_FIELD(io_uring_sync_cancel_reg, fd, uring::abi::IoUringSyncCancelReg, fd),
    UAPI_FIELD(io_uring_sync_cancel_reg, flags, uring::abi::IoUringSyncCancelReg, flags),
    UAPI_FIELD(io_uring_sync_cancel_reg, timeout, uring::abi::IoUringSyncCancelReg, timeout),
    UAPI_FIELD(io_uring_sync_cancel_reg, opcode, uring::abi::IoUringSyncCancelReg, opcode),
    UAPI_FIELD(io_uring_sync_cancel_reg, pad, uring::abi::IoUringSyncCancelReg, pad),
    UAPI_FIELD(io_uring_sync_cancel_reg, pad2, uring::abi::IoUringSyncCancelReg, pad2),
    // io_uring_file_index_range
    UAPI_FIELD(io_uring_file_index_range, off, uring::abi::IoUringFileIndexRange, off),
    UAPI_FIELD(io_uring_file_index_range, len, uring::abi::IoUringFileIndexRange, len),
    UAPI_FIELD(io_uring_file_index_range, resv, uring::abi::IoUringFileIndexRange, resv),
    // io_uring_zcrx_rqe
    UAPI_FIELD(io_uring_zcrx_rqe, off, uring::abi::IoUringZcrxRqe, off),
    UAPI_FIELD(io_uring_zcrx_rqe, len, uring::abi::IoUringZcrxRqe, len),
    UAPI_FIELD(io_uring_zcrx_rqe, __pad, uring::abi::IoUringZcrxRqe, pad),
    // io_uring_zcrx_offsets
    UAPI_FIELD(io_uring_zcrx_offsets, head, uring::abi::IoUringZcrxOffsets, head),
    UAPI_FIELD(io_uring_zcrx_offsets, tail, uring::abi::IoUringZcrxOffsets, tail),
    UAPI_FIELD(io_uring_zcrx_offsets, rqes, uring::abi::IoUringZcrxOffsets, rqes),
    UAPI_FIELD(io_uring_zcrx_offsets, __resv2, uring::abi::IoUringZcrxOffsets, resv2),
    UAPI_FIELD(io_uring_zcrx_offsets, __resv, uring::abi::IoUringZcrxOffsets, resv),
    // io_uring_zcrx_area_reg
    UAPI_FIELD(io_uring_zcrx_area_reg, addr, uring::abi::IoUringZcrxAreaReg, addr),
    UAPI_FIELD(io_uring_zcrx_area_reg, len, uring::abi::IoUringZcrxAreaReg, len),
    UAPI_FIELD(io_uring_zcrx_area_reg, rq_area_token, uring::abi::IoUringZcrxAreaReg, rq_area_token),
    UAPI_FIELD(io_uring_zcrx_area_reg, flags, uring::abi::IoUringZcrxAreaReg, flags),
    UAPI_FIELD(io_uring_zcrx_area_reg, dmabuf_fd, uring::abi::IoUringZcrxAreaReg, dmabuf_fd),
    UAPI_FIELD(io_uring_zcrx_area_reg, __resv2, uring::abi::IoUringZcrxAreaReg, resv2),
    // io_uring_zcrx_ifq_reg (resv[0] became event_desc in Linux 7.3; compare all 9 semantic fields + size/align)
    UAPI_FIELD(io_uring_zcrx_ifq_reg, if_idx, uring::abi::IoUringZcrxIfqReg, if_idx),
    UAPI_FIELD(io_uring_zcrx_ifq_reg, if_rxq, uring::abi::IoUringZcrxIfqReg, if_rxq),
    UAPI_FIELD(io_uring_zcrx_ifq_reg, rq_entries, uring::abi::IoUringZcrxIfqReg, rq_entries),
    UAPI_FIELD(io_uring_zcrx_ifq_reg, flags, uring::abi::IoUringZcrxIfqReg, flags),
    UAPI_FIELD(io_uring_zcrx_ifq_reg, area_ptr, uring::abi::IoUringZcrxIfqReg, area_ptr),
    UAPI_FIELD(io_uring_zcrx_ifq_reg, region_ptr, uring::abi::IoUringZcrxIfqReg, region_ptr),
    UAPI_FIELD(io_uring_zcrx_ifq_reg, offsets, uring::abi::IoUringZcrxIfqReg, offsets),
    UAPI_FIELD(io_uring_zcrx_ifq_reg, zcrx_id, uring::abi::IoUringZcrxIfqReg, zcrx_id),
    UAPI_FIELD(io_uring_zcrx_ifq_reg, rx_buf_len, uring::abi::IoUringZcrxIfqReg, rx_buf_len),
    // io_uring_query_hdr
    UAPI_FIELD(io_uring_query_hdr, next_entry, uring::abi::IoUringQueryHdr, next_entry),
    UAPI_FIELD(io_uring_query_hdr, query_data, uring::abi::IoUringQueryHdr, query_data),
    UAPI_FIELD(io_uring_query_hdr, query_op, uring::abi::IoUringQueryHdr, query_op),
    UAPI_FIELD(io_uring_query_hdr, size, uring::abi::IoUringQueryHdr, size),
    UAPI_FIELD(io_uring_query_hdr, result, uring::abi::IoUringQueryHdr, result),
    UAPI_FIELD(io_uring_query_hdr, __resv, uring::abi::IoUringQueryHdr, resv),
    // io_uring_query_opcode
    UAPI_FIELD(io_uring_query_opcode, nr_request_opcodes, uring::abi::IoUringQueryOpcode, nr_request_opcodes),
    UAPI_FIELD(io_uring_query_opcode, nr_register_opcodes, uring::abi::IoUringQueryOpcode, nr_register_opcodes),
    UAPI_FIELD(io_uring_query_opcode, feature_flags, uring::abi::IoUringQueryOpcode, feature_flags),
    UAPI_FIELD(io_uring_query_opcode, ring_setup_flags, uring::abi::IoUringQueryOpcode, ring_setup_flags),
    UAPI_FIELD(io_uring_query_opcode, enter_flags, uring::abi::IoUringQueryOpcode, enter_flags),
    UAPI_FIELD(io_uring_query_opcode, sqe_flags, uring::abi::IoUringQueryOpcode, sqe_flags),
    UAPI_FIELD(io_uring_query_opcode, nr_query_opcodes, uring::abi::IoUringQueryOpcode, nr_query_opcodes),
    UAPI_FIELD(io_uring_query_opcode, __pad, uring::abi::IoUringQueryOpcode, pad),
    // futex_waitv
    UAPI_FIELD(futex_waitv, val, uring::abi::FutexWaitv, val),
    UAPI_FIELD(futex_waitv, uaddr, uring::abi::FutexWaitv, uaddr),
    UAPI_FIELD(futex_waitv, flags, uring::abi::FutexWaitv, flags),
    UAPI_FIELD(futex_waitv, __reserved, uring::abi::FutexWaitv, reserved),
    // __kernel_timespec
    UAPI_FIELD(__kernel_timespec, tv_sec, uring::abi::KernelTimespec, tv_sec),
    UAPI_FIELD(__kernel_timespec, tv_nsec, uring::abi::KernelTimespec, tv_nsec),
};

static_assert(kConstants.size() >= 150, "required constant keyset minimum");
static_assert(kLayouts.size() >= 30, "required struct keyset minimum");

void PrintConstants() {
  std::printf("  \"constants\": {\n");
  for (std::size_t i = 0; i < kConstants.size(); ++i) {
    const auto& entry = kConstants[i];
    const char* comma = (i + 1 < kConstants.size()) ? "," : "";
    if (entry.is_signed) {
      std::printf("    \"%s\": %lld%s\n", entry.name, static_cast<long long>(static_cast<std::int64_t>(entry.value)), comma);
    } else {
      std::printf("    \"%s\": %llu%s\n", entry.name, static_cast<unsigned long long>(entry.value), comma);
    }
  }
  std::printf("  },\n");
}

void PrintLayouts(bool corrupt_offset) {
  std::size_t next = 0;
  std::printf("  \"structs\": {\n");
  for (std::size_t i = 0; i < kLayouts.size(); ++i) {
    const auto& layout = kLayouts[i];
    const char* sep = "";
    std::printf("    \"%s\": {\"align\": %zu, \"fields\": {", layout.name, layout.align);
    for (; next < kFields.size() && std::strcmp(kFields[next].owner, layout.name) == 0; ++next) {
      std::size_t off = kFields[next].offset;
      if (corrupt_offset && std::strcmp(layout.name, "io_uring_sqe") == 0 &&
          std::strcmp(kFields[next].name, "user_data") == 0) {
        off += 4;
      }
      std::printf("%s\"%s\": %zu", sep, kFields[next].name, off);
      sep = ", ";
    }
    std::printf("}, \"size\": %zu}%s\n", layout.size, (i + 1 < kLayouts.size()) ? "," : "");
  }
  std::printf("  }\n");
}

}  // namespace

int main(int argc, char** argv) {
  bool corrupt_offset = false;
  for (int i = 1; i < argc; ++i) {
    if (std::string_view(argv[i]) == "--corrupt-offset") {
      corrupt_offset = true;
    } else {
      std::fprintf(stderr, "uapi_oracle_cpp: unknown argument: %s\n", argv[i]);
      return EXIT_FAILURE;
    }
  }

  std::sort(kConstants.begin(), kConstants.end(),
            [](const ConstantEntry& a, const ConstantEntry& b) { return std::strcmp(a.name, b.name) < 0; });
  std::sort(kLayouts.begin(), kLayouts.end(),
            [](const LayoutEntry& a, const LayoutEntry& b) { return std::strcmp(a.name, b.name) < 0; });
  std::sort(kFields.begin(), kFields.end(), [](const FieldEntry& a, const FieldEntry& b) {
    const int owner_cmp = std::strcmp(a.owner, b.owner);
    return owner_cmp != 0 ? owner_cmp < 0 : std::strcmp(a.name, b.name) < 0;
  });

  std::printf("{\n");
  PrintConstants();
  PrintLayouts(corrupt_offset);
  std::printf("}\n");
  return (std::fflush(stdout) == 0 && !std::ferror(stdout)) ? EXIT_SUCCESS : EXIT_FAILURE;
}
