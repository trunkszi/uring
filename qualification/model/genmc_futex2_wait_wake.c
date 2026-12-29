#include <assert.h>
#include <pthread.h>
#include <stdatomic.h>

static atomic_int word, waiters;
static int payload, observed, notified;

static void* application(void* arg) {
  (void)arg;
  payload = 1;
  atomic_store_explicit(&word, 1, memory_order_release);
  atomic_thread_fence(memory_order_seq_cst);
  notified = atomic_load_explicit(&waiters, memory_order_relaxed);
  return NULL;
}

static void* kernel(void* arg) {
  (void)arg;
  atomic_fetch_add_explicit(&waiters, 1, memory_order_relaxed);
  atomic_thread_fence(memory_order_seq_cst);
  observed = atomic_load_explicit(&word, memory_order_acquire);
  if (observed) assert(payload == 1);
  return NULL;
}

int main(void) {
  pthread_t thread;
  pthread_create(&thread, NULL, kernel, NULL);
  application(NULL);
  pthread_join(thread, NULL);
  assert(observed || notified);
  return 0;
}
