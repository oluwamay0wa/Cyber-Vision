use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

#[derive(Debug, Clone)]
struct TreeNode {
    split_feature: usize,
    threshold: f64,
    default_left: bool,
    left_child: isize,  // >= 0 internal node idx, < 0 leaf idx (~leaf_idx)
    right_child: isize,
    leaf_value: f64,
    is_leaf: bool,
}

#[derive(Debug, Clone)]
struct Tree {
    #[allow(dead_code)]
    num_leaves: usize,
    shrinkage: f64,
    nodes: Vec<TreeNode>,
    leaf_values: Vec<f64>,
}

#[derive(Debug, Clone)]
pub struct NativeLgbmBooster {
    pub num_class: usize,
    #[allow(dead_code)]
    pub num_features: usize,
    trees: Vec<Tree>,
}

impl NativeLgbmBooster {
    pub fn load_from_file(path: &Path) -> Result<Self, String> {
        let file = File::open(path).map_err(|e| format!("open booster failed: {e}"))?;
        let mut reader = BufReader::with_capacity(1 << 20, file);

        let mut num_class: usize = 0;
        let mut num_features: usize = 0;
        let mut trees: Vec<Tree> = Vec::new();

        let mut line = String::new();
        let mut current_tree: Option<TreeBuilder> = None;

        loop {
            line.clear();
            let read = reader.read_line(&mut line).map_err(|e| format!("read booster failed: {e}"))?;
            if read == 0 {
                break;
            }
            let s = line.trim();
            if s.is_empty() {
                continue;
            }

            if let Some(v) = s.strip_prefix("num_class=") {
                num_class = v.trim().parse::<usize>().unwrap_or(0);
                continue;
            }
            if let Some(v) = s.strip_prefix("max_feature_idx=") {
                if let Ok(idx) = v.trim().parse::<usize>() {
                    num_features = num_features.max(idx + 1);
                }
                continue;
            }

            if s.starts_with("Tree=") {
                if let Some(tb) = current_tree.take() {
                    trees.push(tb.build()?);
                }
                current_tree = Some(TreeBuilder::default());
                continue;
            }

            if let Some(tb) = current_tree.as_mut() {
                if let Some(rest) = s.strip_prefix("num_leaves=") {
                    tb.num_leaves = rest.trim().parse().unwrap_or(0);
                } else if let Some(rest) = s.strip_prefix("shrinkage=") {
                    tb.shrinkage = rest.trim().parse().unwrap_or(1.0);
                } else if let Some(rest) = s.strip_prefix("split_feature=") {
                    tb.split_feature = parse_space_usize(rest);
                } else if let Some(rest) = s.strip_prefix("threshold=") {
                    tb.threshold = parse_space_f64(rest);
                } else if let Some(rest) = s.strip_prefix("decision_type=") {
                    tb.decision_type = parse_space_u32(rest);
                } else if let Some(rest) = s.strip_prefix("default_left=") {
                    tb.default_left = parse_space_bool(rest);
                } else if let Some(rest) = s.strip_prefix("left_child=") {
                    tb.left_child = parse_space_isize(rest);
                } else if let Some(rest) = s.strip_prefix("right_child=") {
                    tb.right_child = parse_space_isize(rest);
                } else if let Some(rest) = s.strip_prefix("leaf_value=") {
                    tb.leaf_value = parse_space_f64(rest);
                }
            }
        }

        if let Some(tb) = current_tree.take() {
            trees.push(tb.build()?);
        }

        if trees.is_empty() {
            return Err("no trees parsed from LightGBM model".to_string());
        }
        if num_class == 0 {
            num_class = 1;
        }

        Ok(Self {
            num_class,
            num_features,
            trees,
        })
    }

    pub fn predict_proba(&self, features: &[f64]) -> Result<Vec<f64>, String> {
        if self.num_class <= 1 {
            let mut raw = 0.0_f64;
            for t in &self.trees {
                raw += t.eval(features) * t.shrinkage;
            }
            let p = 1.0 / (1.0 + (-raw).exp());
            return Ok(vec![1.0 - p, p]);
        }

        let mut scores = vec![0.0_f64; self.num_class];
        for (idx, t) in self.trees.iter().enumerate() {
            let class_idx = idx % self.num_class;
            scores[class_idx] += t.eval(features) * t.shrinkage;
        }

        // Numerically stable softmax
        let max_s = scores.iter().copied().fold(f64::NEG_INFINITY, f64::max);
        let exps: Vec<f64> = scores.iter().map(|&s| (s - max_s).exp()).collect();
        let sum: f64 = exps.iter().sum();
        if sum <= 0.0 || !sum.is_finite() {
            return Err("softmax normalization produced non-finite sum".to_string());
        }
        Ok(exps.into_iter().map(|e| e / sum).collect())
    }
}

#[derive(Default)]
struct TreeBuilder {
    #[allow(dead_code)]
    num_leaves: usize,
    shrinkage: f64,
    split_feature: Vec<usize>,
    threshold: Vec<f64>,
    decision_type: Vec<u32>,
    default_left: Vec<bool>,
    left_child: Vec<isize>,
    right_child: Vec<isize>,
    leaf_value: Vec<f64>,
}

impl TreeBuilder {
    fn build(self) -> Result<Tree, String> {
        let num_leaves = self.num_leaves.max(1);
        let shrinkage = if self.shrinkage == 0.0 { 1.0 } else { self.shrinkage };

        if self.left_child.is_empty() {
            let leaf_val = self.leaf_value.first().copied().unwrap_or(0.0);
            return Ok(Tree {
                num_leaves,
                shrinkage,
                leaf_values: vec![leaf_val],
                    nodes: vec![TreeNode {
                    split_feature: 0,
                    threshold: 0.0,
                    default_left: true,
                    left_child: 0,
                    right_child: 0,
                    leaf_value: leaf_val,
                    is_leaf: true,
                }],
            });
        }

        let num_split = self.left_child.len();
        let mut nodes = Vec::with_capacity(num_split);
        for i in 0..num_split {
            let left = self.left_child[i];
            let right = self.right_child[i];
            let split_feature = self.split_feature.get(i).copied().unwrap_or(0);
            let threshold = self.threshold.get(i).copied().unwrap_or(0.0);
            let default_left = self.default_left.get(i).copied().unwrap_or(true);
            let decision_type = self.decision_type.get(i).copied().unwrap_or(0);

            // LightGBM encodes leaf indices as ~leaf_idx (negative) in child arrays
            let leaf_value = if left < 0 {
                let leaf_idx = (!left) as usize;
                self.leaf_value.get(leaf_idx).copied().unwrap_or(0.0)
            } else {
                0.0
            };

            let is_leaf = left < 0 && right < 0 && decision_type == 0 && i == 0 && num_split == 1;
            nodes.push(TreeNode {
                split_feature,
                threshold,
                default_left,
                left_child: left,
                right_child: right,
                leaf_value,
                is_leaf,
            });
        }

        Ok(Tree { num_leaves, shrinkage, nodes, leaf_values: self.leaf_value })
    }
}

impl Tree {
    fn eval(&self, features: &[f64]) -> f64 {
        if self.nodes.is_empty() {
            return 0.0;
        }
        let mut node_idx: isize = 0;
        let mut guard = 0usize;
        while node_idx >= 0 && (node_idx as usize) < self.nodes.len() && guard < 4096 {
            guard += 1;
            let n = &self.nodes[node_idx as usize];
            if n.is_leaf {
                return n.leaf_value;
            }
            let val = features.get(n.split_feature).copied().unwrap_or(f64::NAN);
            let next = if !val.is_finite() {
                if n.default_left { n.left_child } else { n.right_child }
            } else if val <= n.threshold {
                n.left_child
            } else {
                n.right_child
            };

            if next < 0 {
                let leaf_idx = (!next) as usize;
                return self.leaf_values.get(leaf_idx).copied().unwrap_or(0.0);
            }
            node_idx = next;
        }
        0.0
    }
}

fn parse_space_usize(s: &str) -> Vec<usize> {
    s.split_whitespace().filter_map(|x| x.parse().ok()).collect()
}
fn parse_space_isize(s: &str) -> Vec<isize> {
    s.split_whitespace().filter_map(|x| x.parse().ok()).collect()
}
fn parse_space_u32(s: &str) -> Vec<u32> {
    s.split_whitespace().filter_map(|x| x.parse().ok()).collect()
}
fn parse_space_f64(s: &str) -> Vec<f64> {
    s.split_whitespace().filter_map(|x| x.parse().ok()).collect()
}
fn parse_space_bool(s: &str) -> Vec<bool> {
    s.split_whitespace().map(|x| x == "1" || x.eq_ignore_ascii_case("true")).collect()
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn native_lgbm_model_loads_and_predicts_valid_probs() {
        let mut path = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        path.pop();
        path.push("models");
        path.push("ids_lgbm_v2.txt");

        if !path.exists() {
            return;
        }

        let booster = NativeLgbmBooster::load_from_file(&path).expect("model should load");
        assert_eq!(booster.num_class, 11);

        let features = vec![0.0_f64; 77];
        let probs = booster.predict_proba(&features).expect("predict_proba should succeed");
        assert_eq!(probs.len(), 11);
        assert!(probs.iter().all(|p| p.is_finite() && *p >= 0.0 && *p <= 1.0));

        let sum: f64 = probs.iter().sum();
        assert!((sum - 1.0).abs() < 1e-4, "expected prob sum ~1.0, got {sum}");
    }
}