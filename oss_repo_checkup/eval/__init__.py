"""评估框架：对每个检测项在标注集上算 precision/recall，留下可复现的评估记录，并守护「阈值变更必须重跑评估」。

数据来源（P1 只有合成集；公开已知案例与人工标注属于 P7）：Case.source ∈ {synthetic, public-known, manual}。
标注集只允许聚合特征与假名，不允许出现 login/email 等个人信息（loader 会拒绝）。
"""
