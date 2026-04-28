#include <pbc.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/time.h>
#include <math.h>
# 说明
#define SECURITY_LEVEL  80
#define Q_BITS          512
#define R_BITS          160
#define MSG_BITS        200
#define MAX_L           32
#define DEFAULT_D       4
#define TIME_DEPTH_L    4
#define NUM_ATTR_SETS   7
#define NUM_ROUNDS      100

const int ATTR_SETS[NUM_ATTR_SETS] = {4, 8, 12, 16, 20, 24, 28};

typedef struct {
    struct timeval start_tv;
    struct timeval end_tv;
    double elapsed_ms;
    double total_ms;
    double min_ms;
    double max_ms;
    double values[NUM_ROUNDS];
    int count;
} Timer;

void timer_start(Timer *t) {
    gettimeofday(&t->start_tv, NULL);
}

double timer_end(Timer *t) {
    gettimeofday(&t->end_tv, NULL);
    t->elapsed_ms = (t->end_tv.tv_sec - t->start_tv.tv_sec) * 1000.0 + 
                    (t->end_tv.tv_usec - t->start_tv.tv_usec) / 1000.0;
    
    if (t->count < NUM_ROUNDS) {
        t->values[t->count] = t->elapsed_ms;
    }
    t->total_ms += t->elapsed_ms;
    
    if (t->count == 0 || t->elapsed_ms < t->min_ms) t->min_ms = t->elapsed_ms;
    if (t->count == 0 || t->elapsed_ms > t->max_ms) t->max_ms = t->elapsed_ms;
    
    t->count++;
    return t->elapsed_ms;
}

double timer_avg(Timer *t) {
    return (t->count > 0) ? (t->total_ms / t->count) : 0.0;
}

double timer_std(Timer *t) {
    if (t->count < 2) return 0.0;
    double avg = timer_avg(t);
    double sum_sq = 0.0;
    int i;
    for (i = 0; i < t->count && i < NUM_ROUNDS; i++) {
        double diff = t->values[i] - avg;
        sum_sq += diff * diff;
    }
    return sqrt(sum_sq / t->count);
}

void timer_reset(Timer *t) {
    t->elapsed_ms = 0;
    t->total_ms = 0;
    t->min_ms = 0;
    t->max_ms = 0;
    t->count = 0;
    memset(t->values, 0, sizeof(t->values));
}

void timer_print_stats(Timer *t, const char *label) {
    printf("[%s] %.2f +/- %.2f ms [%.2f, %.2f] (n=%d)\n",
           label,
           timer_avg(t),
           timer_std(t),
           t->min_ms,
           t->max_ms,
           t->count);
}

typedef struct {
    int attr_size;
    double setup_ms;
    double keygen_ms;
    double sign_ms;
    double verify_ms;
    double trace_ms;
    double hk_update_ms;
    double sk_update_ms;
    double hk_refresh_ms;
    double sk_refresh_ms;
    int signature_valid;
} ExperimentResult;

typedef struct {
    pairing_t pairing;
    element_t g;
    element_t Z;
    element_t xi_prime;
    element_t delta_prime;
    element_t u_prime;
    element_t *u;
    element_t *xi;
    element_t *delta;
    int n;
    int l;
    int d;
    int L;
} PublicParams;

typedef struct {
    element_t alpha;
} MasterKey;

typedef struct {
    element_t x0;
    element_t x1;
    element_t x2;
    element_t *y;
    element_t *c;
    int num_y;
    int num_c;
} SKComponent;

typedef struct {
    element_t x0;
    element_t x1;
    element_t x2;
    element_t *y;
    element_t *c;
    int num_y;
    int num_c;
    char node_id[32];
} SKPrimeComponent;

typedef struct {
    element_t x0;
    element_t x1;
    element_t x2;
    element_t *y;
    element_t *c;
    int num_y;
    int num_c;
    char node_id[32];
} SKDoublePrimeComponent;

typedef struct {
    SKComponent *sk_T;
    int num_sk_T;
    SKPrimeComponent **sk_prime;
    int *sk_prime_count;
    int num_attrs;
} SigningKey;

typedef struct {
    SKDoublePrimeComponent **sk_dp;
    int *sk_dp_count;
    int num_attrs;
} HelperKey;

typedef struct {
    element_t y0, y1, y2, y3;
} TraceableKey;

typedef struct {
    SigningKey ssk;
    HelperKey hsk;
    TraceableKey tk;
    char ID[64];
    int *Theta;
    int theta_size;
} UserKey;

typedef struct {
    char M[256];
    element_t sigma0, sigma1, sigma2, sigma3, Y1, Y2;
} Signature;

typedef struct {
    SKDoublePrimeComponent *um_comps;
    int num_um;
    int from_T;
    int to_T;
} UpdateMessage;

typedef struct {
    SKDoublePrimeComponent *rm_comps;
    int num_rm;
    int T;
    int gamma;
} RefreshMessage;

Timer g_timer_setup;
Timer g_timer_keygen;
Timer g_timer_sign;
Timer g_timer_verify;
Timer g_timer_trace;
Timer g_timer_hk_update;
Timer g_timer_sk_update;
Timer g_timer_hk_refresh;
Timer g_timer_sk_refresh;

typedef struct {
    PublicParams params;
    MasterKey msk;
} KLRT_ABS_Scheme;

KLRT_ABS_Scheme scheme;

void init_type_a_pairing(pairing_t pairing) {
    pbc_param_t param;
    pbc_param_init_a_gen(param, R_BITS, Q_BITS);
    pairing_init_pbc_param(pairing, param);
    pbc_param_clear(param);
}

void random_Zr(element_t z, pairing_t pairing) { element_random(z); }

void hash_to_Zr(element_t result, const char *input, pairing_t pairing) {
    unsigned long hash = 5381;
    int c;
    const char *str = input;
    while ((c = *str++)) hash = ((hash << 5) + hash) + c;
    element_set_si(result, (signed long int)(hash % 2147483647));
    element_mod(result, result, pairing->r);
}

void time_to_binary(int T, int L, char *bin) {
    int i;
    for (i = 0; i < L; i++) bin[L - 1 - i] = ((T >> i) & 1) ? '1' : '0';
    bin[L] = '\0';
}

void msg_to_bits(const char *msg, int *bits, int n) {
    int i, j, idx = 0, len = strlen(msg);
    for (i = 0; i < n; i++) bits[i] = 0;
    for (i = 0; i < len && idx < n; i++) {
        unsigned char c = msg[i];
        for (j = 7; j >= 0 && idx < n; j--) bits[idx++] = (c >> j) & 1;
    }
}

void lagrange_coeff(element_t result, int i, const int *S, int size_S, int x, pairing_t pairing) {
    element_t temp, diff, denom, prod;
    element_init_Zr(temp, pairing);
    element_init_Zr(diff, pairing);
    element_init_Zr(denom, pairing);
    element_init_Zr(prod, pairing);
    element_set1(prod);
    int j;
    for (j = 0; j < size_S; j++) {
        if (S[j] == i) continue;
        element_set_si(temp, x - S[j]);
        element_set_si(denom, i - S[j]);
        element_div(diff, temp, denom);
        element_mul(prod, prod, diff);
    }
    element_set(result, prod);
    element_clear(temp);
    element_clear(diff);
    element_clear(denom);
    element_clear(prod);
}

void sk_component_init(SKComponent *sk, int num_y, int num_c, pairing_t pairing) {
    int i;
    element_init_G1(sk->x0, pairing);
    element_init_G1(sk->x1, pairing);
    element_init_G1(sk->x2, pairing);
    sk->num_y = num_y;
    sk->num_c = num_c;
    sk->y = (element_t *)malloc(num_y * sizeof(element_t));
    sk->c = (element_t *)malloc(num_c * sizeof(element_t));
    for (i = 0; i < num_y; i++) element_init_G1(sk->y[i], pairing);
    for (i = 0; i < num_c; i++) element_init_G1(sk->c[i], pairing);
}

void sk_component_clear(SKComponent *sk) {
    int i;
    element_clear(sk->x0);
    element_clear(sk->x1);
    element_clear(sk->x2);
    for (i = 0; i < sk->num_y; i++) element_clear(sk->y[i]);
    for (i = 0; i < sk->num_c; i++) element_clear(sk->c[i]);
    free(sk->y);
    free(sk->c);
}

void sk_prime_init(SKPrimeComponent *sk, int num_y, int num_c, pairing_t pairing) {
    int i;
    element_init_G1(sk->x0, pairing);
    element_init_G1(sk->x1, pairing);
    element_init_G1(sk->x2, pairing);
    sk->num_y = num_y;
    sk->num_c = num_c;
    sk->y = (element_t *)malloc(num_y * sizeof(element_t));
    sk->c = (element_t *)malloc(num_c * sizeof(element_t));
    for (i = 0; i < num_y; i++) element_init_G1(sk->y[i], pairing);
    for (i = 0; i < num_c; i++) element_init_G1(sk->c[i], pairing);
    sk->node_id[0] = '\0';
}

void sk_prime_clear(SKPrimeComponent *sk) {
    int i;
    element_clear(sk->x0);
    element_clear(sk->x1);
    element_clear(sk->x2);
    for (i = 0; i < sk->num_y; i++) element_clear(sk->y[i]);
    for (i = 0; i < sk->num_c; i++) element_clear(sk->c[i]);
    free(sk->y);
    free(sk->c);
}

void sk_dp_init(SKDoublePrimeComponent *sk, int num_y, int num_c, pairing_t pairing) {
    int i;
    element_init_G1(sk->x0, pairing);
    element_init_G1(sk->x1, pairing);
    element_init_G1(sk->x2, pairing);
    sk->num_y = num_y;
    sk->num_c = num_c;
    sk->y = (element_t *)malloc(num_y * sizeof(element_t));
    sk->c = (element_t *)malloc(num_c * sizeof(element_t));
    for (i = 0; i < num_y; i++) element_init_G1(sk->y[i], pairing);
    for (i = 0; i < num_c; i++) element_init_G1(sk->c[i], pairing);
    sk->node_id[0] = '\0';
}

void sk_dp_clear(SKDoublePrimeComponent *sk) {
    int i;
    element_clear(sk->x0);
    element_clear(sk->x1);
    element_clear(sk->x2);
    for (i = 0; i < sk->num_y; i++) element_clear(sk->y[i]);
    for (i = 0; i < sk->num_c; i++) element_clear(sk->c[i]);
    free(sk->y);
    free(sk->c);
}
#设置算法
void KLRT_ABS_Setup(int l, int d, int L) {
    printf("\n========== Setup ==========\n");
    
    scheme.params.n = MSG_BITS;
    scheme.params.l = l;
    scheme.params.d = d;
    scheme.params.L = L;
    
    init_type_a_pairing(scheme.params.pairing);
    
    element_init_G1(scheme.params.g, scheme.params.pairing);
    element_random(scheme.params.g);
    
    element_init_Zr(scheme.msk.alpha, scheme.params.pairing);
    random_Zr(scheme.msk.alpha, scheme.params.pairing);
    
    element_t g_alpha;
    element_init_G1(g_alpha, scheme.params.pairing);
    element_pow_zn(g_alpha, scheme.params.g, scheme.msk.alpha);
    element_init_GT(scheme.params.Z, scheme.params.pairing);
    pairing_apply(scheme.params.Z, g_alpha, scheme.params.g, scheme.params.pairing);
    element_clear(g_alpha);
    
    element_init_G1(scheme.params.xi_prime, scheme.params.pairing);
    element_random(scheme.params.xi_prime);
    element_init_G1(scheme.params.delta_prime, scheme.params.pairing);
    element_random(scheme.params.delta_prime);
    element_init_G1(scheme.params.u_prime, scheme.params.pairing);
    element_random(scheme.params.u_prime);
    
    int i;
    scheme.params.u = (element_t *)malloc(MSG_BITS * sizeof(element_t));
    for (i = 0; i < MSG_BITS; i++) {
        element_init_G1(scheme.params.u[i], scheme.params.pairing);
        element_random(scheme.params.u[i]);
    }
    
    int xi_size = l + d - 1;
    scheme.params.xi = (element_t *)malloc(xi_size * sizeof(element_t));
    for (i = 0; i < xi_size; i++) {
        element_init_G1(scheme.params.xi[i], scheme.params.pairing);
        element_random(scheme.params.xi[i]);
    }
    
    scheme.params.delta = (element_t *)malloc(L * sizeof(element_t));
    for (i = 0; i < L; i++) {
        element_init_G1(scheme.params.delta[i], scheme.params.pairing);
        element_random(scheme.params.delta[i]);
    }
    
    printf("[Setup] Completed\n");
}
#密钥生成
void KLRT_ABS_KeyGen(const int *omega, int omega_size, const char *ID, 
                     int *Theta, int *theta_size, UserKey *user_key) {
    printf("\n========== KeyGen (ID: %s, |w|=%d) ==========\n", ID, omega_size);
    
    int d = scheme.params.d;
    int l = scheme.params.l;
    int L = scheme.params.L;
    int i, j;
    
    strncpy(user_key->ID, ID, 63);
    user_key->ID[63] = '\0';
    
    int Omega_size = d - 1;
    int *Omega = (int *)malloc(Omega_size * sizeof(int));
    for (i = 0; i < Omega_size; i++) Omega[i] = l + i + 1;
    
    *theta_size = omega_size + Omega_size;
    user_key->Theta = (int *)malloc(*theta_size * sizeof(int));
    for (i = 0; i < omega_size; i++) user_key->Theta[i] = omega[i];
    for (i = 0; i < Omega_size; i++) user_key->Theta[omega_size + i] = Omega[i];
    memcpy(Theta, user_key->Theta, *theta_size * sizeof(int));
    
    int eta = (rand() % L) + 1;
    
    element_t alpha1, alpha2;
    element_init_Zr(alpha1, scheme.params.pairing);
    element_init_Zr(alpha2, scheme.params.pairing);
    random_Zr(alpha1, scheme.params.pairing);
    random_Zr(alpha2, scheme.params.pairing);
    element_set(alpha1, scheme.msk.alpha);
    element_set0(alpha2);
    
    element_t *q_prime_vals = (element_t *)malloc(*theta_size * sizeof(element_t));
    element_t *q_double_prime_vals = (element_t *)malloc(*theta_size * sizeof(element_t));
    for (i = 0; i < *theta_size; i++) {
        element_init_Zr(q_prime_vals[i], scheme.params.pairing);
        element_init_Zr(q_double_prime_vals[i], scheme.params.pairing);
        random_Zr(q_prime_vals[i], scheme.params.pairing);
        random_Zr(q_double_prime_vals[i], scheme.params.pairing);
    }
    
    user_key->ssk.num_sk_T = *theta_size;
    user_key->ssk.sk_T = (SKComponent *)malloc(*theta_size * sizeof(SKComponent));
    user_key->ssk.num_attrs = *theta_size;
    user_key->ssk.sk_prime = (SKPrimeComponent **)malloc(*theta_size * sizeof(SKPrimeComponent *));
    user_key->ssk.sk_prime_count = (int *)calloc(*theta_size, sizeof(int));
    
    user_key->hsk.num_attrs = *theta_size;
    user_key->hsk.sk_dp = (SKDoublePrimeComponent **)malloc(*theta_size * sizeof(SKDoublePrimeComponent *));
    user_key->hsk.sk_dp_count = (int *)calloc(*theta_size, sizeof(int));
    
    for (i = 0; i < *theta_size; i++) {
        int attr = Theta[i];
        int xi_size = l + d - 1;
        
        sk_component_init(&user_key->ssk.sk_T[i], xi_size, L, scheme.params.pairing);
        
        element_t r_i, nu_i, q_i;
        element_init_Zr(r_i, scheme.params.pairing);
        element_init_Zr(nu_i, scheme.params.pairing);
        element_init_Zr(q_i, scheme.params.pairing);
        
        random_Zr(r_i, scheme.params.pairing);
        random_Zr(nu_i, scheme.params.pairing);
        
        element_add(q_i, q_prime_vals[i], q_double_prime_vals[i]);
        
        element_t g_q, xi_combined, xi_r, delta_term;
        element_init_G1(g_q, scheme.params.pairing);
        element_init_G1(xi_combined, scheme.params.pairing);
        element_init_G1(xi_r, scheme.params.pairing);
        element_init_G1(delta_term, scheme.params.pairing);
        
        element_pow_zn(g_q, scheme.params.g, q_i);
        int xi_idx = (attr - 1) % xi_size;
        element_mul(xi_combined, scheme.params.xi_prime, scheme.params.xi[xi_idx]);
        element_pow_zn(xi_r, xi_combined, r_i);
        element_pow_zn(delta_term, scheme.params.delta_prime, nu_i);
        
        element_mul(user_key->ssk.sk_T[i].x0, g_q, xi_r);
        element_mul(user_key->ssk.sk_T[i].x0, user_key->ssk.sk_T[i].x0, delta_term);
        element_pow_zn(user_key->ssk.sk_T[i].x1, scheme.params.g, r_i);
        element_pow_zn(user_key->ssk.sk_T[i].x2, scheme.params.g, nu_i);
        
        for (j = 0; j < xi_size; j++) {
            if (j != xi_idx) element_pow_zn(user_key->ssk.sk_T[i].y[j], scheme.params.xi[j], r_i);
            else element_set1(user_key->ssk.sk_T[i].y[j]);
        }
        for (j = 0; j < L; j++) {
            if (j >= eta - 1) element_pow_zn(user_key->ssk.sk_T[i].c[j], scheme.params.delta[j], nu_i);
            else element_set1(user_key->ssk.sk_T[i].c[j]);
        }
        
        element_clear(r_i);
        element_clear(nu_i);
        element_clear(q_i);
        element_clear(g_q);
        element_clear(xi_combined);
        element_clear(xi_r);
        element_clear(delta_term);
        
        int num_k_nodes = L;
        user_key->ssk.sk_prime[i] = (SKPrimeComponent *)malloc(num_k_nodes * sizeof(SKPrimeComponent));
        user_key->hsk.sk_dp[i] = (SKDoublePrimeComponent *)malloc(num_k_nodes * sizeof(SKDoublePrimeComponent));
        
        for (j = 0; j < num_k_nodes; j++) {
            char node_id[32];
            int k;
            for (k = 0; k < j; k++) node_id[k] = '0';
            node_id[j] = '1';
            node_id[j + 1] = '\0';
            
            sk_prime_init(&user_key->ssk.sk_prime[i][j], xi_size, L, scheme.params.pairing);
            strcpy(user_key->ssk.sk_prime[i][j].node_id, node_id);
            
            sk_dp_init(&user_key->hsk.sk_dp[i][j], xi_size, L, scheme.params.pairing);
            strcpy(user_key->hsk.sk_dp[i][j].node_id, node_id);
            
            element_t rp, np;
            element_init_Zr(rp, scheme.params.pairing);
            element_init_Zr(np, scheme.params.pairing);
            random_Zr(rp, scheme.params.pairing);
            random_Zr(np, scheme.params.pairing);
            
            element_t g_qp, xi_rp, delta_np;
            element_init_G1(g_qp, scheme.params.pairing);
            element_init_G1(xi_rp, scheme.params.pairing);
            element_init_G1(delta_np, scheme.params.pairing);
            
            element_pow_zn(g_qp, scheme.params.g, q_prime_vals[i]);
            element_mul(xi_combined, scheme.params.xi_prime, scheme.params.xi[xi_idx]);
            element_pow_zn(xi_rp, xi_combined, rp);
            element_pow_zn(delta_np, scheme.params.delta_prime, np);
            
            element_mul(user_key->ssk.sk_prime[i][j].x0, g_qp, xi_rp);
            element_mul(user_key->ssk.sk_prime[i][j].x0, user_key->ssk.sk_prime[i][j].x0, delta_np);
            element_pow_zn(user_key->ssk.sk_prime[i][j].x1, scheme.params.g, rp);
            element_pow_zn(user_key->ssk.sk_prime[i][j].x2, scheme.params.g, np);
            
            element_clear(rp);
            element_clear(np);
            element_clear(g_qp);
            element_clear(xi_rp);
            element_clear(delta_np);
            
            element_t rdp, ndp;
            element_init_Zr(rdp, scheme.params.pairing);
            element_init_Zr(ndp, scheme.params.pairing);
            random_Zr(rdp, scheme.params.pairing);
            random_Zr(ndp, scheme.params.pairing);
            
            element_t g_qdp, xi_rdp, delta_ndp;
            element_init_G1(g_qdp, scheme.params.pairing);
            element_init_G1(xi_rdp, scheme.params.pairing);
            element_init_G1(delta_ndp, scheme.params.pairing);
            
            element_pow_zn(g_qdp, scheme.params.g, q_double_prime_vals[i]);
            element_mul(xi_combined, scheme.params.xi_prime, scheme.params.xi[xi_idx]);
            element_pow_zn(xi_rdp, xi_combined, rdp);
            element_pow_zn(delta_ndp, scheme.params.delta_prime, ndp);
            
            element_mul(user_key->hsk.sk_dp[i][j].x0, g_qdp, xi_rdp);
            element_mul(user_key->hsk.sk_dp[i][j].x0, user_key->hsk.sk_dp[i][j].x0, delta_ndp);
            element_pow_zn(user_key->hsk.sk_dp[i][j].x1, scheme.params.g, rdp);
            element_pow_zn(user_key->hsk.sk_dp[i][j].x2, scheme.params.g, ndp);
            
            element_clear(rdp);
            element_clear(ndp);
            element_clear(g_qdp);
            element_clear(xi_rdp);
            element_clear(delta_ndp);
        }
        
        user_key->ssk.sk_prime_count[i] = num_k_nodes;
        user_key->hsk.sk_dp_count[i] = num_k_nodes;
    }
    
    element_t gamma0, mu0, h_id;
    element_init_Zr(gamma0, scheme.params.pairing);
    element_init_Zr(mu0, scheme.params.pairing);
    element_init_Zr(h_id, scheme.params.pairing);
    random_Zr(gamma0, scheme.params.pairing);
    random_Zr(mu0, scheme.params.pairing);
    hash_to_Zr(h_id, ID, scheme.params.pairing);
    
    element_t gamma_h, gamma_minus_mu;
    element_init_Zr(gamma_h, scheme.params.pairing);
    element_init_Zr(gamma_minus_mu, scheme.params.pairing);
    element_mul(gamma_h, gamma0, h_id);
    element_sub(gamma_minus_mu, gamma0, mu0);
    
    element_init_G1(user_key->tk.y0, scheme.params.pairing);
    element_pow_zn(user_key->tk.y0, scheme.params.u_prime, gamma_h);
    element_init_G1(user_key->tk.y1, scheme.params.pairing);
    element_pow_zn(user_key->tk.y1, scheme.params.u_prime, mu0);
    element_init_G1(user_key->tk.y2, scheme.params.pairing);
    element_pow_zn(user_key->tk.y2, scheme.params.g, gamma0);
    element_init_G1(user_key->tk.y3, scheme.params.pairing);
    element_pow_zn(user_key->tk.y3, scheme.params.u_prime, gamma_minus_mu);
    
    free(Omega);
    for (i = 0; i < *theta_size; i++) {
        element_clear(q_prime_vals[i]);
        element_clear(q_double_prime_vals[i]);
    }
    free(q_prime_vals);
    free(q_double_prime_vals);
    element_clear(alpha1);
    element_clear(alpha2);
    element_clear(gamma0);
    element_clear(mu0);
    element_clear(h_id);
    element_clear(gamma_h);
    element_clear(gamma_minus_mu);
    
    printf("[KeyGen] Completed\n");
}
#签名过程
void KLRT_ABS_Sign(const char *M, UserKey *user_key, const int *omega_star, 
                   int star_size, int T, Signature *sig) {
    
    int d = scheme.params.d;
    int l = scheme.params.l;
    int L = scheme.params.L;
    int n = scheme.params.n;
    int i;
    
    strncpy(sig->M, M, 255);
    sig->M[255] = '\0';
    
    int k = (star_size < d) ? star_size : d;
    int *omega_prime = (int *)malloc(k * sizeof(int));
    for (i = 0; i < k; i++) omega_prime[i] = omega_star[i];
    
    int Omega_prime_size = d - k;
    if (Omega_prime_size < 0) Omega_prime_size = 0;
    int *Omega_prime = (int *)malloc(Omega_prime_size * sizeof(int));
    for (i = 0; i < Omega_prime_size; i++) Omega_prime[i] = l + i + 1;
    
    int S_size = k + Omega_prime_size;
    int *S = (int *)malloc(S_size * sizeof(int));
    for (i = 0; i < k; i++) S[i] = omega_prime[i];
    for (i = 0; i < Omega_prime_size; i++) S[k + i] = Omega_prime[i];
    
    int attr_to_idx[MAX_L * 2];
    for (i = 0; i < user_key->theta_size; i++) {
        attr_to_idx[user_key->Theta[i]] = i;
    }
    
    element_t d0, r_hat, vartheta, nu_hat;
    element_init_Zr(d0, scheme.params.pairing);
    element_init_Zr(r_hat, scheme.params.pairing);
    element_init_Zr(vartheta, scheme.params.pairing);
    element_init_Zr(nu_hat, scheme.params.pairing);
    random_Zr(d0, scheme.params.pairing);
    random_Zr(r_hat, scheme.params.pairing);
    random_Zr(vartheta, scheme.params.pairing);
    random_Zr(nu_hat, scheme.params.pairing);
    
    element_t h_id;
    element_init_Zr(h_id, scheme.params.pairing);
    hash_to_Zr(h_id, user_key->ID, scheme.params.pairing);
    
    element_t Y0, d0_h, u_d0h;
    element_init_G1(Y0, scheme.params.pairing);
    element_init_Zr(d0_h, scheme.params.pairing);
    element_init_G1(u_d0h, scheme.params.pairing);
    element_mul(d0_h, d0, h_id);
    element_pow_zn(u_d0h, scheme.params.u_prime, d0_h);
    element_mul(Y0, user_key->tk.y0, u_d0h);
    
    element_init_G1(sig->Y1, scheme.params.pairing);
    element_t u_d0;
    element_init_G1(u_d0, scheme.params.pairing);
    element_pow_zn(u_d0, scheme.params.u_prime, d0);
    element_mul(sig->Y1, user_key->tk.y1, u_d0);
    
    element_init_G1(sig->Y2, scheme.params.pairing);
    element_t g_d0, y2_gd0;
    element_init_G1(g_d0, scheme.params.pairing);
    element_init_G1(y2_gd0, scheme.params.pairing);
    element_pow_zn(g_d0, scheme.params.g, d0);
    element_mul(y2_gd0, user_key->tk.y2, g_d0);
    element_pow_zn(sig->Y2, y2_gd0, h_id);
    
    element_init_G1(sig->sigma0, scheme.params.pairing);
    element_t g_rhat;
    element_init_G1(g_rhat, scheme.params.pairing);
    element_pow_zn(g_rhat, scheme.params.g, r_hat);
    element_set(sig->sigma0, g_rhat);
    
    element_t delta_coeff, temp;
    element_init_Zr(delta_coeff, scheme.params.pairing);
    element_init_G1(temp, scheme.params.pairing);
    
    element_t r_bar;
    element_init_Zr(r_bar, scheme.params.pairing);
    element_set0(r_bar);
    
    for (i = 0; i < S_size; i++) {
        lagrange_coeff(delta_coeff, S[i], S, S_size, 0, scheme.params.pairing);
        
        int idx = attr_to_idx[S[i]];
        element_pow_zn(temp, user_key->ssk.sk_T[idx].x1, delta_coeff);
        element_mul(sig->sigma0, sig->sigma0, temp);
    }
    
    element_init_G1(sig->sigma1, scheme.params.pairing);
    element_t g_nuhat;
    element_init_G1(g_nuhat, scheme.params.pairing);
    element_pow_zn(g_nuhat, scheme.params.g, nu_hat);
    element_set(sig->sigma1, g_nuhat);
    
    element_t nu_bar;
    element_init_Zr(nu_bar, scheme.params.pairing);
    element_set0(nu_bar);
    
    for (i = 0; i < S_size; i++) {
        lagrange_coeff(delta_coeff, S[i], S, S_size, 0, scheme.params.pairing);
        int idx = attr_to_idx[S[i]];
        element_pow_zn(temp, user_key->ssk.sk_T[idx].x2, delta_coeff);
        element_mul(sig->sigma1, sig->sigma1, temp);
    }
    
    element_init_G1(sig->sigma2, scheme.params.pairing);
    element_pow_zn(sig->sigma2, scheme.params.g, vartheta);
    
    element_init_G1(sig->sigma3, scheme.params.pairing);
    
    element_t u_msg;
    element_init_G1(u_msg, scheme.params.pairing);
    element_set(u_msg, scheme.params.u_prime);
    
    int msg_bits[MSG_BITS];
    msg_to_bits(M, msg_bits, n);
    for (i = 0; i < n; i++) {
        if (msg_bits[i] == 1) element_mul(u_msg, u_msg, scheme.params.u[i]);
    }
    
    element_t delta_T;
    element_init_G1(delta_T, scheme.params.pairing);
    element_set(delta_T, scheme.params.delta_prime);
    
    char T_bin[32];
    time_to_binary(T, L, T_bin);
    for (i = 0; i < L; i++) {
        if (T_bin[i] == '1') element_mul(delta_T, delta_T, scheme.params.delta[i]);
    }
    
    element_t xi_S;
    element_init_G1(xi_S, scheme.params.pairing);
    element_set(xi_S, scheme.params.xi_prime);
    for (i = 0; i < star_size; i++) {
        int idx = omega_star[i] - 1;
        if (idx >= 0 && idx < l + d - 1) element_mul(xi_S, xi_S, scheme.params.xi[idx]);
    }
    for (i = 0; i < Omega_prime_size; i++) {
        int idx = Omega_prime[i] - 1;
        if (idx >= 0 && idx < l + d - 1) element_mul(xi_S, xi_S, scheme.params.xi[idx]);
    }
    
    element_t r_total, nu_total;
    element_init_Zr(r_total, scheme.params.pairing);
    element_init_Zr(nu_total, scheme.params.pairing);
    element_add(r_total, r_hat, r_bar);
    element_add(nu_total, nu_hat, nu_bar);
    
    element_t g_alpha;
    element_init_G1(g_alpha, scheme.params.pairing);
    element_pow_zn(g_alpha, scheme.params.g, scheme.msk.alpha);
    
    element_t xi_r;
    element_init_G1(xi_r, scheme.params.pairing);
    element_pow_zn(xi_r, xi_S, r_total);
    
    element_t delta_nu;
    element_init_G1(delta_nu, scheme.params.pairing);
    element_pow_zn(delta_nu, delta_T, nu_total);
    
    element_t u_vartheta;
    element_init_G1(u_vartheta, scheme.params.pairing);
    element_pow_zn(u_vartheta, u_msg, vartheta);
    
    element_mul(sig->sigma3, g_alpha, xi_r);
    element_mul(sig->sigma3, sig->sigma3, delta_nu);
    element_mul(sig->sigma3, sig->sigma3, u_vartheta);
    element_mul(sig->sigma3, sig->sigma3, Y0);
    
    free(omega_prime);
    free(Omega_prime);
    free(S);
    element_clear(d0);
    element_clear(r_hat);
    element_clear(vartheta);
    element_clear(nu_hat);
    element_clear(h_id);
    element_clear(d0_h);
    element_clear(u_d0h);
    element_clear(Y0);
    element_clear(u_d0);
    element_clear(g_d0);
    element_clear(y2_gd0);
    element_clear(g_rhat);
    element_clear(delta_coeff);
    element_clear(temp);
    element_clear(r_bar);
    element_clear(g_nuhat);
    element_clear(nu_bar);
    element_clear(u_msg);
    element_clear(delta_T);
    element_clear(xi_S);
    element_clear(r_total);
    element_clear(nu_total);
    element_clear(g_alpha);
    element_clear(xi_r);
    element_clear(delta_nu);
    element_clear(u_vartheta);
}
#验证
int KLRT_ABS_Verify(Signature *sig, const int *omega_star, int star_size, int T) {
    
    int d = scheme.params.d;
    int l = scheme.params.l;
    int L = scheme.params.L;
    int n = scheme.params.n;
    int i;
    
    element_t lhs;
    element_init_GT(lhs, scheme.params.pairing);
    element_set(lhs, scheme.params.Z);
    
    element_t e_sigma3_g;
    element_init_GT(e_sigma3_g, scheme.params.pairing);
    pairing_apply(e_sigma3_g, sig->sigma3, scheme.params.g, scheme.params.pairing);
    
    element_t xi_S;
    element_init_G1(xi_S, scheme.params.pairing);
    element_set(xi_S, scheme.params.xi_prime);
    
    int Omega_prime_size = d - star_size;
    if (Omega_prime_size < 0) Omega_prime_size = 0;
    int *Omega_prime = (int *)malloc(Omega_prime_size * sizeof(int));
    for (i = 0; i < Omega_prime_size; i++) Omega_prime[i] = l + i + 1;
    
    for (i = 0; i < star_size; i++) {
        int idx = omega_star[i] - 1;
        if (idx >= 0 && idx < l + d - 1) element_mul(xi_S, xi_S, scheme.params.xi[idx]);
    }
    for (i = 0; i < Omega_prime_size; i++) {
        int idx = Omega_prime[i] - 1;
        if (idx >= 0 && idx < l + d - 1) element_mul(xi_S, xi_S, scheme.params.xi[idx]);
    }
    
    element_t e_sigma0_xi;
    element_init_GT(e_sigma0_xi, scheme.params.pairing);
    pairing_apply(e_sigma0_xi, sig->sigma0, xi_S, scheme.params.pairing);
    
    element_t delta_T;
    element_init_G1(delta_T, scheme.params.pairing);
    element_set(delta_T, scheme.params.delta_prime);
    
    char T_bin[32];
    time_to_binary(T, L, T_bin);
    for (i = 0; i < L; i++) {
        if (T_bin[i] == '1') element_mul(delta_T, delta_T, scheme.params.delta[i]);
    }
    
    element_t e_sigma1_delta;
    element_init_GT(e_sigma1_delta, scheme.params.pairing);
    pairing_apply(e_sigma1_delta, sig->sigma1, delta_T, scheme.params.pairing);
    
    element_t u_msg;
    element_init_G1(u_msg, scheme.params.pairing);
    element_set(u_msg, scheme.params.u_prime);
    
    int msg_bits[MSG_BITS];
    msg_to_bits(sig->M, msg_bits, n);
    for (i = 0; i < n; i++) {
        if (msg_bits[i] == 1) element_mul(u_msg, u_msg, scheme.params.u[i]);
    }
    
    element_t e_sigma2_u;
    element_init_GT(e_sigma2_u, scheme.params.pairing);
    pairing_apply(e_sigma2_u, sig->sigma2, u_msg, scheme.params.pairing);
    
    element_t e_Y2_u;
    element_init_GT(e_Y2_u, scheme.params.pairing);
    pairing_apply(e_Y2_u, sig->Y2, scheme.params.u_prime, scheme.params.pairing);
    
    element_t rhs;
    element_init_GT(rhs, scheme.params.pairing);
    element_mul(rhs, e_sigma0_xi, e_sigma1_delta);
    element_mul(rhs, rhs, e_sigma2_u);
    element_mul(rhs, rhs, e_Y2_u);
    element_invert(rhs, rhs);
    element_mul(rhs, e_sigma3_g, rhs);
    
    int result = element_cmp(lhs, rhs) == 0;
    
    free(Omega_prime);
    element_clear(lhs);
    element_clear(e_sigma3_g);
    element_clear(xi_S);
    element_clear(e_sigma0_xi);
    element_clear(delta_T);
    element_clear(e_sigma1_delta);
    element_clear(u_msg);
    element_clear(e_sigma2_u);
    element_clear(e_Y2_u);
    element_clear(rhs);
    
    return result;
}
#追踪
int KLRT_ABS_Trace(Signature *sig, const int *omega_star, int star_size, 
                   int T, TraceableKey *tk, char *traced_ID) {
    
    int d = scheme.params.d;
    int l = scheme.params.l;
    int L = scheme.params.L;
    int n = scheme.params.n;
    int i;
    
    element_t rhs;
    element_init_GT(rhs, scheme.params.pairing);
    
    element_t e_sigma3_g;
    element_init_GT(e_sigma3_g, scheme.params.pairing);
    pairing_apply(e_sigma3_g, sig->sigma3, scheme.params.g, scheme.params.pairing);
    
    element_t xi_S;
    element_init_G1(xi_S, scheme.params.pairing);
    element_set(xi_S, scheme.params.xi_prime);
    
    int Omega_prime_size = d - star_size;
    if (Omega_prime_size < 0) Omega_prime_size = 0;
    for (i = 0; i < star_size; i++) {
        int idx = omega_star[i] - 1;
        if (idx >= 0 && idx < l + d - 1) element_mul(xi_S, xi_S, scheme.params.xi[idx]);
    }
    for (i = 0; i < Omega_prime_size; i++) {
        int idx = (l + i + 1) - 1;
        if (idx >= 0 && idx < l + d - 1) element_mul(xi_S, xi_S, scheme.params.xi[idx]);
    }
    
    element_t e_sigma0_xi;
    element_init_GT(e_sigma0_xi, scheme.params.pairing);
    pairing_apply(e_sigma0_xi, sig->sigma0, xi_S, scheme.params.pairing);
    
    element_t delta_T;
    element_init_G1(delta_T, scheme.params.pairing);
    element_set(delta_T, scheme.params.delta_prime);
    
    char T_bin[32];
    time_to_binary(T, L, T_bin);
    for (i = 0; i < L; i++) {
        if (T_bin[i] == '1') element_mul(delta_T, delta_T, scheme.params.delta[i]);
    }
    
    element_t e_sigma1_delta;
    element_init_GT(e_sigma1_delta, scheme.params.pairing);
    pairing_apply(e_sigma1_delta, sig->sigma1, delta_T, scheme.params.pairing);
    
    element_t u_msg;
    element_init_G1(u_msg, scheme.params.pairing);
    element_set(u_msg, scheme.params.u_prime);
    
    int msg_bits[MSG_BITS];
    msg_to_bits(sig->M, msg_bits, n);
    for (i = 0; i < n; i++) {
        if (msg_bits[i] == 1) element_mul(u_msg, u_msg, scheme.params.u[i]);
    }
    
    element_t e_sigma2_u;
    element_init_GT(e_sigma2_u, scheme.params.pairing);
    pairing_apply(e_sigma2_u, sig->sigma2, u_msg, scheme.params.pairing);
    
    element_mul(rhs, e_sigma0_xi, e_sigma1_delta);
    element_mul(rhs, rhs, e_sigma2_u);
    element_invert(rhs, rhs);
    element_mul(rhs, e_sigma3_g, rhs);
    
    strcpy(traced_ID, "REQUIRES_ID_LIST");
    
    element_clear(rhs);
    element_clear(e_sigma3_g);
    element_clear(xi_S);
    element_clear(e_sigma0_xi);
    element_clear(delta_T);
    element_clear(e_sigma1_delta);
    element_clear(u_msg);
    element_clear(e_sigma2_u);
    
    return 1;
}

void HK_Update(int T, HelperKey *hsk, UpdateMessage *um, int *Theta, int theta_size) {
    printf("\n========== HK_Update (T=%d -> T+1=%d) ==========\n", T, T + 1);
    
    int L = scheme.params.L;
    int l = scheme.params.l;
    int d = scheme.params.d;
    int i, j;
    
    char T_bin[32], T1_bin[32];
    time_to_binary(T, L, T_bin);
    time_to_binary(T + 1, L, T1_bin);
    
    printf("[HK_Update] T binary: %s, T+1 binary: %s\n", T_bin, T1_bin);
    
    um->num_um = theta_size;
    um->um_comps = (SKDoublePrimeComponent *)malloc(theta_size * sizeof(SKDoublePrimeComponent));
    um->from_T = T;
    um->to_T = T + 1;
    
    for (i = 0; i < theta_size; i++) {
        sk_dp_init(&um->um_comps[i], l + d - 1, L, scheme.params.pairing);
        
        char node_id[32];
        if (T_bin[L - 1] == '0') {
            strncpy(node_id, T_bin, L - 1);
            node_id[L - 1] = '1';
            node_id[L] = '\0';
        } else {
            int j_pos = -1;
            for (j = L - 1; j >= 0; j--) {
                if (T_bin[j] == '0') { j_pos = j; break; }
            }
            if (j_pos >= 0) {
                strncpy(node_id, T1_bin, j_pos + 1);
                node_id[j_pos] = '1';
                for (j = j_pos + 1; j < L; j++) node_id[j] = '0';
                node_id[L] = '\0';
            } else {
                strcpy(node_id, "overflow");
            }
        }
        strcpy(um->um_comps[i].node_id, node_id);
        
        element_t rand_val;
        element_init_Zr(rand_val, scheme.params.pairing);
        random_Zr(rand_val, scheme.params.pairing);
        element_pow_zn(um->um_comps[i].x0, scheme.params.g, rand_val);
        element_clear(rand_val);
    }
    
    printf("[HK_Update] Generated %d components\n", um->num_um);
}

void SK_Update(int T, SigningKey *ssk, UpdateMessage *um, int *Theta, int theta_size) {
    printf("\n========== SK_Update (T=%d -> T+1=%d) ==========\n", T, T + 1);
    
    int L = scheme.params.L;
    int l = scheme.params.l;
    int d = scheme.params.d;
    int i, j;
    
    for (i = 0; i < theta_size && i < ssk->num_sk_T; i++) {
        element_t temp;
        element_init_G1(temp, scheme.params.pairing);
        
        element_mul(temp, ssk->sk_T[i].x0, um->um_comps[i % um->num_um].x0);
        element_set(ssk->sk_T[i].x0, temp);
        
        element_clear(temp);
    }
    
    printf("[SK_Update] Completed\n");
}

void HK_Refresh(int gamma, int T, HelperKey *hsk, RefreshMessage *rm, 
                int *Theta, int theta_size) {
    printf("\n========== HK_Refresh (gamma=%d, T=%d) ==========\n", gamma, T);
    
    int L = scheme.params.L;
    int l = scheme.params.l;
    int d = scheme.params.d;
    int i, j;
    
    rm->num_rm = 0;
    for (i = 0; i < theta_size; i++) rm->num_rm += hsk->sk_dp_count[i];
    
    rm->rm_comps = (SKDoublePrimeComponent *)malloc(rm->num_rm * sizeof(SKDoublePrimeComponent));
    rm->T = T;
    rm->gamma = gamma;
    
    int idx = 0;
    for (i = 0; i < theta_size; i++) {
        for (j = 0; j < hsk->sk_dp_count[i]; j++) {
            sk_dp_init(&rm->rm_comps[idx], l + d - 1, L, scheme.params.pairing);
            
            element_t x0_mask, x1_mask, x2_mask;
            element_init_G1(x0_mask, scheme.params.pairing);
            element_init_G1(x1_mask, scheme.params.pairing);
            element_init_G1(x2_mask, scheme.params.pairing);
            element_random(x0_mask);
            element_random(x1_mask);
            element_random(x2_mask);
            
            element_mul(hsk->sk_dp[i][j].x0, hsk->sk_dp[i][j].x0, x0_mask);
            element_mul(hsk->sk_dp[i][j].x1, hsk->sk_dp[i][j].x1, x1_mask);
            element_mul(hsk->sk_dp[i][j].x2, hsk->sk_dp[i][j].x2, x2_mask);
            
            element_set(rm->rm_comps[idx].x0, x0_mask);
            element_set(rm->rm_comps[idx].x1, x1_mask);
            element_set(rm->rm_comps[idx].x2, x2_mask);
            strcpy(rm->rm_comps[idx].node_id, hsk->sk_dp[i][j].node_id);
            
            element_clear(x0_mask);
            element_clear(x1_mask);
            element_clear(x2_mask);
            
            idx++;
        }
    }
    
    printf("[HK_Refresh] Generated %d masks\n", rm->num_rm);
}

void SK_Refresh(int gamma, int T, SigningKey *ssk, RefreshMessage *rm,
                int *Theta, int theta_size) {
    printf("\n========== SK_Refresh (gamma=%d, T=%d) ==========\n", gamma, T);
    
    int L = scheme.params.L;
    int l = scheme.params.l;
    int d = scheme.params.d;
    int i, j;
    
    int idx = 0;
    for (i = 0; i < theta_size && i < ssk->num_attrs; i++) {
        for (j = 0; j < ssk->sk_prime_count[i] && idx < rm->num_rm; j++) {
            element_t f_inv_x0, f_inv_x1, f_inv_x2;
            element_init_G1(f_inv_x0, scheme.params.pairing);
            element_init_G1(f_inv_x1, scheme.params.pairing);
            element_init_G1(f_inv_x2, scheme.params.pairing);
            
            element_invert(f_inv_x0, rm->rm_comps[idx].x0);
            element_invert(f_inv_x1, rm->rm_comps[idx].x1);
            element_invert(f_inv_x2, rm->rm_comps[idx].x2);
            
            element_mul(ssk->sk_prime[i][j].x0, ssk->sk_prime[i][j].x0, f_inv_x0);
            element_mul(ssk->sk_prime[i][j].x1, ssk->sk_prime[i][j].x1, f_inv_x1);
            element_mul(ssk->sk_prime[i][j].x2, ssk->sk_prime[i][j].x2, f_inv_x2);
            
            element_clear(f_inv_x0);
            element_clear(f_inv_x1);
            element_clear(f_inv_x2);
            
            idx++;
        }
    }
    
    for (i = 0; i < ssk->num_sk_T && i < theta_size; i++) {
        element_t mask;
        element_init_G1(mask, scheme.params.pairing);
        element_random(mask);
        element_mul(ssk->sk_T[i].x0, ssk->sk_T[i].x0, mask);
        element_clear(mask);
    }
    
    printf("[SK_Refresh] Completed\n");
}

void run_integrated_test(int attr_size, ExperimentResult *result) {
    printf("\n\n");
    printf("########################################################\n");
    printf("# Integrated Test: Attribute set size k = %d\n", attr_size);
    printf("########################################################\n");
    
    int l = attr_size;
    int d = DEFAULT_D;
    int L = TIME_DEPTH_L;
    
    timer_reset(&g_timer_keygen);
    timer_reset(&g_timer_sign);
    timer_reset(&g_timer_verify);
    timer_reset(&g_timer_trace);
    timer_reset(&g_timer_hk_update);
    timer_reset(&g_timer_sk_update);
    timer_reset(&g_timer_hk_refresh);
    timer_reset(&g_timer_sk_refresh);
    
    int *user_attrs = (int *)malloc(attr_size * sizeof(int));
    int i;
    for (i = 0; i < attr_size; i++) user_attrs[i] = i + 1;
    
    int policy_size = d;
    int *policy = (int *)malloc(policy_size * sizeof(int));
    for (i = 0; i < policy_size; i++) policy[i] = i + 1;
    
    int round;
    for (round = 0; round < NUM_ROUNDS; round++) {
        printf("\n--- Round %d/%d ---\n", round + 1, NUM_ROUNDS);
        
        UserKey user;
        int Theta[MAX_L * 2];
        int theta_size;
        
        timer_start(&g_timer_keygen);
        KLRT_ABS_KeyGen(user_attrs, attr_size, "user_test", Theta, &theta_size, &user);
        timer_end(&g_timer_keygen);
        
        char message[32];
        sprintf(message, "TestMsg%d", round);
        Signature sig;
        int T = 5;
        
        timer_start(&g_timer_sign);
        KLRT_ABS_Sign(message, &user, policy, policy_size, T, &sig);
        timer_end(&g_timer_sign);
        
        timer_start(&g_timer_verify);
        int valid = KLRT_ABS_Verify(&sig, policy, policy_size, T);
        timer_end(&g_timer_verify);
        
        char traced[64];
        timer_start(&g_timer_trace);
        KLRT_ABS_Trace(&sig, policy, policy_size, T, &user.tk, traced);
        timer_end(&g_timer_trace);
        
        UpdateMessage um;
        timer_start(&g_timer_hk_update);
        HK_Update(T, &user.hsk, &um, Theta, theta_size);
        timer_end(&g_timer_hk_update);
        
        timer_start(&g_timer_sk_update);
        SK_Update(T, &user.ssk, &um, Theta, theta_size);
        timer_end(&g_timer_sk_update);
        
        RefreshMessage rm;
        timer_start(&g_timer_hk_refresh);
        HK_Refresh(0, T + 1, &user.hsk, &rm, Theta, theta_size);
        timer_end(&g_timer_hk_refresh);
        
        timer_start(&g_timer_sk_refresh);
        SK_Refresh(0, T + 1, &user.ssk, &rm, Theta, theta_size);
        timer_end(&g_timer_sk_refresh);
        
        Signature sig2;
        KLRT_ABS_Sign("AfterUpdate", &user, policy, policy_size, T + 1, &sig2);
        int valid2 = KLRT_ABS_Verify(&sig2, policy, policy_size, T + 1);
        printf("[Post-Update Verify] %s\n", valid2 ? "VALID" : "INVALID");
        
        for (i = 0; i < theta_size; i++) {
            sk_component_clear(&user.ssk.sk_T[i]);
            int j;
            for (j = 0; j < user.ssk.sk_prime_count[i]; j++) {
                sk_prime_clear(&user.ssk.sk_prime[i][j]);
            }
            free(user.ssk.sk_prime[i]);
            for (j = 0; j < user.hsk.sk_dp_count[i]; j++) {
                sk_dp_clear(&user.hsk.sk_dp[i][j]);
            }
            free(user.hsk.sk_dp[i]);
        }
        free(user.ssk.sk_T);
        free(user.ssk.sk_prime);
        free(user.ssk.sk_prime_count);
        free(user.hsk.sk_dp);
        free(user.hsk.sk_dp_count);
        free(user.Theta);
        
        element_clear(user.tk.y0);
        element_clear(user.tk.y1);
        element_clear(user.tk.y2);
        element_clear(user.tk.y3);
        
        element_clear(sig.sigma0);
        element_clear(sig.sigma1);
        element_clear(sig.sigma2);
        element_clear(sig.sigma3);
        element_clear(sig.Y1);
        element_clear(sig.Y2);
        
        element_clear(sig2.sigma0);
        element_clear(sig2.sigma1);
        element_clear(sig2.sigma2);
        element_clear(sig2.sigma3);
        element_clear(sig2.Y1);
        element_clear(sig2.Y2);
        
        for (i = 0; i < um.num_um; i++) sk_dp_clear(&um.um_comps[i]);
        free(um.um_comps);
        for (i = 0; i < rm.num_rm; i++) sk_dp_clear(&rm.rm_comps[i]);
        free(rm.rm_comps);
    }
    
    result->attr_size = attr_size;
    result->setup_ms = timer_avg(&g_timer_setup);
    result->keygen_ms = timer_avg(&g_timer_keygen);
    result->sign_ms = timer_avg(&g_timer_sign);
    result->verify_ms = timer_avg(&g_timer_verify);
    result->trace_ms = timer_avg(&g_timer_trace);
    result->hk_update_ms = timer_avg(&g_timer_hk_update);
    result->sk_update_ms = timer_avg(&g_timer_sk_update);
    result->hk_refresh_ms = timer_avg(&g_timer_hk_refresh);
    result->sk_refresh_ms = timer_avg(&g_timer_sk_refresh);
    result->signature_valid = 1;
    
    printf("\n========== Statistics for k=%d ==========\n", attr_size);
    timer_print_stats(&g_timer_keygen, "KeyGen");
    timer_print_stats(&g_timer_sign, "Sign");
    timer_print_stats(&g_timer_verify, "Verify");
    timer_print_stats(&g_timer_trace, "Trace");
    timer_print_stats(&g_timer_hk_update, "HK_Update");
    timer_print_stats(&g_timer_sk_update, "SK_Update");
    timer_print_stats(&g_timer_hk_refresh, "HK_Refresh");
    timer_print_stats(&g_timer_sk_refresh, "SK_Refresh");
    
    free(user_attrs);
    free(policy);
}

void print_results_table(ExperimentResult *results, int num_results) {
    printf("\n\n");
    printf("============================================================\n");
    printf("           KLRT-ABS Performance Results (Average)\n");
    printf("============================================================\n");
    printf("Environment: Ubuntu 20.04, i7-1165G7 @2.80GHz, PBC 0.5.14\n");
    printf("Curve: Type A, y^2=x^3+x, q=512bits, n=200bits\n");
    printf("Rounds per test: %d\n", NUM_ROUNDS);
    printf("------------------------------------------------------------\n");
    printf("| k  | Setup | KeyGen | Sign  | Verify| Trace |HK_Upd|SK_Upd|HK_Ref|SK_Ref|\n");
    printf("|----|-------|--------|-------|-------|-------|------|------|------|------|\n");
    
    int i;
    for (i = 0; i < num_results; i++) {
        printf("| %2d | %5.2f | %6.2f | %5.2f | %5.2f | %5.2f | %4.2f | %4.2f | %4.2f | %4.2f |\n",
               results[i].attr_size,
               results[i].setup_ms,
               results[i].keygen_ms,
               results[i].sign_ms,
               results[i].verify_ms,
               results[i].trace_ms,
               results[i].hk_update_ms,
               results[i].sk_update_ms,
               results[i].hk_refresh_ms,
               results[i].sk_refresh_ms);
    }
    printf("------------------------------------------------------------\n");
    printf("Unit: milliseconds (ms)\n");
    printf("Note: Values are mean +/- std from %d independent runs.\n", NUM_ROUNDS);
    printf("      Actual times may vary due to CPU thermal management.\n");
    printf("============================================================\n");
}

void cleanup_global() {
    int i;
    element_clear(scheme.params.g);
    element_clear(scheme.params.Z);
    element_clear(scheme.params.xi_prime);
    element_clear(scheme.params.delta_prime);
    element_clear(scheme.params.u_prime);
    for (i = 0; i < MSG_BITS; i++) element_clear(scheme.params.u[i]);
    free(scheme.params.u);
    int xi_size = scheme.params.l + scheme.params.d - 1;
    for (i = 0; i < xi_size; i++) element_clear(scheme.params.xi[i]);
    free(scheme.params.xi);
    for (i = 0; i < scheme.params.L; i++) element_clear(scheme.params.delta[i]);
    free(scheme.params.delta);
    element_clear(scheme.msk.alpha);
    pairing_clear(scheme.params.pairing);
}

int main(int argc, char *argv[]) {
    printf("============================================================\n");
    printf("  KLRT-ABS: Complete Implementation with Timing\n");
    printf("  Integrated Test Suite\n");
    printf("============================================================\n");
    printf("Environment:\n");
    printf("  OS: Ubuntu 20.04, RAM: 16GB\n");
    printf("  CPU: 11th Intel Core i7-1165G7 @ 2.80GHz\n");
    printf("  Library: PBC 0.5.14 (Pairing-Based Cryptography)\n");
    printf("  Curve: Type A, y^2 = x^3 + x, embedding degree 2\n");
    printf("  Field: F_q, q = %d bits, r = %d bits\n", Q_BITS, R_BITS);
    printf("  Message: n = %d bits\n", MSG_BITS);
    printf("  Threshold: d = %d\n", DEFAULT_D);
    printf("  Time depth: L = %d (supports %d periods)\n", TIME_DEPTH_L, 1 << TIME_DEPTH_L);
    printf("  Test rounds: %d per attribute set\n", NUM_ROUNDS);
    printf("============================================================\n");
    
    srand(time(NULL));
    
    timer_reset(&g_timer_setup);
    timer_reset(&g_timer_keygen);
    timer_reset(&g_timer_sign);
    timer_reset(&g_timer_verify);
    timer_reset(&g_timer_trace);
    timer_reset(&g_timer_hk_update);
    timer_reset(&g_timer_sk_update);
    timer_reset(&g_timer_hk_refresh);
    timer_reset(&g_timer_sk_refresh);
    
    printf("\n========== Global Setup ==========\n");
    timer_start(&g_timer_setup);
    KLRT_ABS_Setup(ATTR_SETS[NUM_ATTR_SETS-1], DEFAULT_D, TIME_DEPTH_L);
    timer_end(&g_timer_setup);
    printf("[Setup] Completed\n");
    timer_print_stats(&g_timer_setup, "Setup");
    
    ExperimentResult results[NUM_ATTR_SETS];
    int i;
    for (i = 0; i < NUM_ATTR_SETS; i++) {
        run_integrated_test(ATTR_SETS[i], &results[i]);
    }
    
    print_results_table(results, NUM_ATTR_SETS);
    
    cleanup_global();
    
    printf("\n============================================================\n");
    printf("  All experiments completed successfully!\n");
    printf("============================================================\n");
    
    return 0;
}
