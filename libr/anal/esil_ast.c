/* radare2 - LGPL - Copyright 2022 - bemodtwz */

#include <r_util.h>
#include <r_anal.h>

#define            xxxdebug eprintf // XXX debuging only

static inline int token_len(const char *str) {
	const char *next = strchr (str, ',');
	if (next && next > str) {
		return next - str;
	}
	return strlen (str);
}

static inline void add_many_params (RAnalEsilASTNode *node, RList *stack) {
	int i;
	for (i = 0; i < node->many.op->pop; i++) {
		r_list_prepend (node->many.params, r_list_pop (stack));
	}
}

static inline bool token_set_type(RAnalEsil *esil, RAnalEsilASTNode *node, const char *token, RList *stack) {
	RAnalEsilOp *op = r_anal_esil_get_op (esil, token);
	if (op) {
		if (r_list_length (stack) < op->pop) {
			eprintf ("ESIL Op %s at addr 0x%" PFMT64x " offset: %d lacks enough args on stack\n", token, node->addr, node->offset);
			return false;
		}
		switch (op->pop) {
		case 0:
			xxxdebug ("unexpected!!!");
			r_warn_if_reached ();
			return false;
		case 1:
			node->type = R_ANAL_EAST_UNARY_OP;
			node->unary.op = op;
			node->unary.left = r_list_pop (stack);
			xxxdebug ("%s uninary operator on %s\n", node->token, node->unary.left->token);
			break;
		case 2:
			node->type = R_ANAL_EAST_BINARY_OP;
			node->binary.op = op;
			node->binary.left = r_list_pop (stack);
			node->binary.right = r_list_pop (stack);
			xxxdebug ("%s binary operator on %s, %s\n", node->token, node->binary.left->token, node->binary.right->token);
			break;
		default:
			node->type = R_ANAL_EAST_MANY_OP;
			node->many.op = op;
			add_many_params (node, stack);
			xxxdebug ("%s multi op on %d args\n", token, op->pop);
			break;
		}
		return true;
	}
	node->type = R_ANAL_EAST_UNKNOWN;
	xxxdebug ("%s Not an op!\n", token);
	return true;
}

static bool esil_ast_parse_str(RAnalEsil *esil, ut64 addr, RList *stack, const char *prg) {
	r_return_val_if_fail (stack && prg && esil, false);

	RAnalEsilASTNode *node = NULL;
	int off = 0;
	while (prg && *prg) {
		node = r_anal_esil_ast_new ();
		if (!node) {
			goto err;
		}
		node->len = token_len (prg);
		node->token = r_str_ndup (prg, node->len);
		if (!node->token) {
			goto err;
		}

		node->offset = off;
		node->addr = addr;
		if (!token_set_type (esil, node, node->token, stack)) {
			goto err;
		}

		// prg + off could point at ',' or '\0'
		off += node->len;
		prg += node->len;
		if (*prg) {
			off++;
			prg++;
		}

		r_list_push (stack, node); // no goto err now or double free
	}
	return true;

err:
	r_anal_esil_ast_free (node);
	return false;
}

R_API RAnalEsilASTNode *r_anal_esil_ast_new() {
	return R_NEW0 (RAnalEsilASTNode);
}

R_API void r_anal_esil_ast_free(RAnalEsilASTNode *node) {
	if (node) {
		free (node->token);
		switch (node->type) {
		case R_ANAL_EAST_IMMEDIATE:
			break;
		case R_ANAL_EAST_UNARY_OP:
			r_anal_esil_ast_free (node->unary.left);
			break;
		case R_ANAL_EAST_BINARY_OP:
			r_anal_esil_ast_free (node->binary.left);
			r_anal_esil_ast_free (node->binary.right);
			break;
		case R_ANAL_EAST_MANY_OP:
			r_list_free (node->many.params);
			break;
		default:
			r_warn_if_reached ();
			break;
		}
		free (node);
	}
}

R_API RList *r_anal_esil_ast_add_bb(RAnal *anal, RAnalBlock *bb) {
	r_return_val_if_fail (anal && bb && anal->esil, NULL);

	RList *list = r_list_newf ((RListFree)r_anal_esil_ast_free);
	RList *stack = r_list_newf ((RListFree)r_anal_esil_ast_free);
	ut8 *bb_buf = (ut8 *) calloc (1, bb->size);
	if (!list || !stack || !bb_buf) {
		goto clean_err;
	}
	if (!anal->iob.read_at (anal->iob.io, bb->addr, (ut8 *)bb_buf, bb->size)) {
		goto clean_err;
	}
	RAnalOp op = { 0 };

	// TODO: This is ESIL code should/can it skip RAnalOp and get ESIL directlly?
	int i;
	for (i = 0; i < bb->ninstr; i++) {
		const ut64 prev_pos = r_anal_bb_offset_inst (bb, i);
		const ut64 op_addr = r_anal_bb_opaddr_i (bb, i);
		int buflen = bb->size - prev_pos;
		if (buflen <= 0) {
			xxxdebug ("Bad inst at: 0x%" PFMT64x "\n", op_addr);
			continue;
		}
		ut8 *loc = bb_buf + prev_pos;
		if (r_anal_op (anal, &op, op_addr, loc, buflen, R_ANAL_OP_MASK_ESIL) > 0) {
			const char *prg = r_strbuf_get (&op.esil);
			xxxdebug("[0x%08" PFMT64x "] esil: %s\n", op_addr, prg);
			if (R_STR_ISNOTEMPTY (prg) && !esil_ast_parse_str (anal->esil, bb->addr, stack, prg)) {
				goto clean_err;
			}
		} else {
			xxxdebug("[0x%08" PFMT64x "] NO ESIL\n", op_addr);
		}
		r_anal_op_fini (&op);
	}
	return list;

clean_err:
	r_list_free (list);
	r_list_free (stack);
	free (bb_buf);
	return NULL;
}
